#!/usr/bin/env python3
"""Avisa de parches y versiones nuevas y los aplica cuando lo confirmas desde Telegram.

En el nodo Proxmox, junto a analisis-central.py:
    python3 /root/aprobaciones.py instalar | github | estado | revertir
    python3 /root/aprobaciones.py historial [CT] | desbloquear CT | ocupado

Puede ser el mismo bot de los avisos (es el único que escucha pulsaciones) o uno propio.
"""
import base64
import argparse
import contextlib
import datetime as dt
import getpass
import html
import importlib.util
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ajustes
import historial
import politicas
import recuperacion
from historial import redact
from politicas import WINDOW, next_window

CONFIG = Path('/root/.aprobaciones.json')
STATE = Path('/var/lib/aprobaciones/estado.json')
UNIT = Path('/etc/systemd/system/aprobaciones.service')
VALID = 24 * 3600          # un botón caduca
PLANNED = 7 * 86400        # lo programado aguanta si alguna noche no se puede aplicar
REMIND = 7 * 86400         # lo ignorado se vuelve a ofrecer
SCAN_EVERY = 6 * 3600
KEEP = 48 * 3600           # vida del snapshot de una actualización
RELAY_EVERY = 600
CFG = ajustes.load()
PANEL = CFG['monitoring_ip'] and ajustes.grafana(CFG) + '/d/infra-agentes'
AGENTS = CFG['agentes_nombre']         # nombre del CT donde corre agente.py
MONITOR = CFG['monitoring_ct']
# Loki solo se alcanza desde dentro de los contenedores de Monitoring.
PUSH = ("import sys,urllib.request;urllib.request.urlopen(urllib.request.Request("
        "'http://loki:3100/loki/api/v1/push',sys.stdin.buffer.read(),"
        "{'Content-Type':'application/json'}),timeout=30)")

# Los actualizadores de Community Scripts descargan código y preguntan: PHS_SILENT elige solo.
COMMUNITY = ('export HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; '
             'PHS_SILENT=1 TERM=dumb /usr/bin/update </dev/null')

CATALOG = {      # aplicaciones que sabe actualizar; en qué CT están lo dice la configuración
    'adguard': dict(
        title='AdGuard', repo='AdguardTeam/AdGuardHome', space=1000,
        version='/opt/AdGuardHome/AdGuardHome --version',
        update='/opt/AdGuardHome/AdGuardHome --update && systemctl restart AdGuardHome',
        services=['AdGuardHome'], warning='La resolución de nombres se corta unos segundos.'),
    'npm': dict(
        title='Nginx Proxy Manager', repo='NginxProxyManager/nginx-proxy-manager',
        space=2000, version='cat /app/package.json', update=COMMUNITY,
        services=['npm', 'openresty'],
        warning='Tarda varios minutos y las webs publicadas se caen mientras.'),
    'vaultwarden': dict(
        title='Vaultwarden', repo='dani-garcia/vaultwarden', space=5000,
        version='/opt/vaultwarden/bin/vaultwarden --version', update=COMMUNITY,
        services=['vaultwarden'],
        warning='Compila durante mucho rato. Hasta que acabe no guardes contraseñas nuevas: '
                'si hay que deshacer, se perderían.'),
    'omniroute': dict(
        title='OmniRoute', repo='diegosouzapw/OmniRoute', space=2000,
        version='docker exec "$(docker ps --format "{{.Names}} {{.Image}}" | grep -i omniroute '
                "| head -1 | cut -d' ' -f1)\" cat /app/package.json",
        update='cd /opt/omniroute && docker compose pull && docker compose up -d',
        services=[], warning='OmniRoute se reinicia.'),
}

APPS = {key: dict(CATALOG[key], ct=ct) for key, ct in CFG['apps'].items() if key in CATALOG}

# Proyectos propios desplegados con docker compose: git pull y reconstruir.
DEPLOY = CFG['despliegues']
WEBS = CFG['webs']                      # dominio -> proyecto, si no se quiere buscar
DIAGNOSE = CFG['ia_diagnostico']        # la IA investiga los errores 5xx de las webs publicadas
ARREGLO_AUTO = CFG['ia_arreglo_automatico']    # el PR de arreglo se abre solo, sin botón
FIXES_PER_DAY = 2
SUSPECTS = '/var/lib/infra/avisos/state.json'     # estado de telegram-elite, en el CT de Monitoring
DIAGNOSES_PER_DAY = 6
FIXABLE = re.compile(r'^\s*arreglo en c[oó]digo:\s*s[ií]\s*\.?\s*$', re.I | re.M)
RISKY = ('Saltos de versión mayor', 'Cambio de paquete')    # propuestas que se prueban antes

def market(ct):
    """¿Ese CT lleva algo que solo se toca con el mercado cerrado?"""
    return any(spec['ct'] == ct and spec.get('market') for spec in DEPLOY.values())


def totals(events):
    """El repaso, sumado por proyecto."""
    result = {}
    for event in events:
        if event.get('tipo') != 'repaso':
            continue
        row = result.setdefault(str(event.get('repo')), dict(pendientes=0, criticos=0, altos=0,
                                                              revisado=False))
        if event.get('estado') == 'ok':
            row['revisado'] = True
            for key in ('pendientes', 'criticos', 'altos'):
                row[key] += event.get(key, 0)
    return result


STEPS = dict(pr=1, integrado=2, desplegado=3, descartado=4)


def closing_card(done, before, review, left):
    """Todo lo hecho desde el último resumen, en una sola tarjeta."""
    safe = lambda value: html.escape(str(value))
    bad = any(not item['ok'] for item in done)
    title = '⚠️ <b>ACTUALIZACIONES · RESUMEN CON FALLOS</b>' if bad else \
        '🏁 <b>TODO ACTUALIZADO · RESUMEN</b>'
    rows = [f"{'✅' if i['ok'] else '❌'} <b>{safe(i['name'])}:</b> {safe(i['text'][:160])}"
            for i in done]
    text = title + '\n\n<blockquote>' + '\n'.join(rows) + '</blockquote>'
    for repo, row in review.items():
        if not row.get('revisado'):
            continue
        old = before.get(repo, row)
        text += (f"\n🛡 <b>{safe(repo)}</b>: críticas {old['criticos']} → {row['criticos']} · "
                 f"altas {old['altos']} → {row['altos']} · {row['pendientes']} pendientes")
    for repo, names in left.items():
        if names:
            text += f'\n❌ <b>Sin arreglar en {safe(repo)}:</b> {safe(names)}'
    return text[:3900]


RESULTS = dict(pr='Propuesta abierta', pendiente='Propuesta esperándote',
               integrado='Propuesta ya integrada', nada='Al día, sin propuesta',
               fallo='No se pudo preparar la propuesta')


def reason(text):
    """El motivo en una línea legible; el volcado técnico se queda en el registro."""
    line = (str(text or '').strip().splitlines() or [''])[0]
    line = re.sub(r'^\.: ', '', line.split(' · ')[0])
    line = re.split(r'[{}\[\]]|: *,? *$', line)[0]
    return line.strip(' ,:')[:120]


def short(repo):
    name = str(repo)
    for extra in CFG['acortar']:
        name = name.replace(extra, '')
    return name


def digest(review, proposals, impacts=()):
    """El informe del agente: una ficha por proyecto."""
    safe = lambda value: html.escape(str(value or ''))
    done = {event.get('repo'): event for event in proposals}
    cards = []
    for repo in list(review) + [r for r in done if r not in review]:
        row, event = review.get(repo), done.get(repo, {})
        state = event.get('estado')
        lines = []
        if row and row['revisado']:
            dot = '🔴' if row['criticos'] else '🟠' if row['altos'] else '🟢'
            lines.append(f"{row['criticos']} críticas · {row['altos']} altas · "
                         f"{row['pendientes']} pendientes")
        else:
            dot = '⚪'
            if row:
                lines.append('Sin revisar')
        if state:
            lines.append(f"<i>{RESULTS.get(state, safe(state))}</i>")
        if event.get('arreglados'):
            lines.append('🛡 Arregla: ' + safe(event['arreglados'][:150]))
        if event.get('sin_arreglar'):
            lines.append('❌ Sin arreglar: ' + safe(event['sin_arreglar'][:150]))
        if state == 'fallo' and reason(event.get('motivo')):
            lines.append('Motivo: ' + safe(reason(event['motivo'])))
        for item in [i for i in impacts if i.get('repo') == repo][:4]:
            where = f" ({item['donde']})" if item.get('donde') else ''
            lines.append(f"🔎 ¿Te afecta {safe(item.get('nombre'))}? "
                         f"<b>{safe(item.get('resultado'))}</b>{safe(where)}. "
                         f"{safe(str(item.get('razon', ''))[:160])}")
        if state == 'pr' and DEPLOY.get(repo, {}).get('market'):
            lines.append('➜ Intégrala con el mercado cerrado.')
        cards.append(f'{dot} <b>{safe(short(repo))}</b>\n<blockquote>'
                     + '\n'.join(lines) + '</blockquote>')
    return ('🤖 <b>DEPENDENCIAS · INFORME</b>\n\n' + '\n'.join(cards))[:3900]


def links(proposals):
    rows = [[{'text': f"Ver propuesta · {short(e.get('repo'))}", 'url': e['url']}]
            for e in proposals if e.get('url')]
    return {'inline_keyboard': rows + ([[{'text': 'Abrir panel', 'url': PANEL}]] if PANEL else [])}


def undeployed(name, ct, commits, pulls):
    """La tarjeta de lo ya integrado: qué trae y qué pasa al pulsar."""
    numbers = {int(n) for c in commits for n in re.findall(r'(?:pull request |\()#(\d+)', c)}
    rows = []
    for pull in pulls:
        if pull['number'] not in numbers or not pull.get('merged_at'):
            continue
        body = pull.get('body') or ''
        rows.append(f"📌 <b>{html.escape(pull.get('title', ''))}</b>")
        for title in ('Fallos de seguridad', 'Cambios'):
            found = re.findall(r'^- (.+)$', (body.split(f'**{title}**', 1) + [''])[1]
                               .split('\n\n', 1)[0], re.M)
            rows += [f'• {html.escape(line[:120])}' for line in found[:5]]
            if len(found) > 5:
                rows.append(f'• y {len(found) - 5} más')
    if not rows:
        rows = [f'• {html.escape(c)}' for c in commits
                if not c.startswith('Merge pull request')][:8]
    return (f'🔵 <b>{html.escape(name)}: listo para desplegar</b>\nCT {ct} · ya está en GitHub, '
            'todavía no en marcha\n\n<b>Qué trae</b>\n<blockquote>' + '\n'.join(rows)[:1500]
            + '</blockquote>\nAl desplegar: snapshot, reconstrucción y un corte corto. Si algo '
              'falla, vuelve la versión anterior.')


def pinned(body):
    """Los servicios cuya imagen fijada sube de versión, según la propuesta."""
    block = (body.split('**Imagen fijada**', 1) + [''])[1].split('\n\n', 1)[0]
    return re.findall(r'^- ([\w.-]+): ', block, re.M)


def proposal(name, pull, market):
    """La tarjeta de una propuesta, resumida de su descripción."""
    body = pull.get('body') or ''
    safe = html.escape
    section = lambda title: re.findall(
        r'^- (.+)$', (body.split(f'**{title}**', 1) + [''])[1].split('\n\n', 1)[0], re.M)
    rows = []

    def field(icon, label, value):
        rows.append(f'{icon} <b>{label}:</b> {safe(value)}')

    changes = section('Cambios')
    indirect = re.search(r'y (\d+) dependencias indirectas', body)
    if changes:
        direct = sum(not c.startswith('y ') for c in changes)
        field('📦', 'Cambios', f"{direct} {'directa' if direct == 1 else 'directas'}" + (f' y {indirect[1]} indirectas'
                                                       if indirect else ''))
    for line in section('Fallos de seguridad')[:6]:
        if line.startswith('✅'):
            field('🛡', 'Arregla', line.lstrip('✅ ')[:80])
        else:
            field('❌', 'No arregla', line.lstrip('❌ ')[:80])
    for icon, label, prefix in (('✅', 'Pasa', '✅ Comprobado y pasa: '),
                                ('⚠️', 'Ya fallaba antes', '⚠️ Ya fallaba antes: ')):
        found = re.search('^' + prefix + '(.+)$', body, re.M)
        if found:
            field(icon, label, found[1])
    text = (f'🟣 <b>{safe(name.upper())} · ACTUALIZACIÓN LISTA</b>\n'
            f"Propuesta #{pull['number']} · {safe(pull['title'])}")
    if rows:
        text += '\n\n<blockquote>' + '\n'.join(rows) + '</blockquote>'
    if 'Toca el inicio de sesión' in body:
        text += '\n⚠️ Prueba el inicio de sesión después de desplegar.'
    if '**Imagen**' in body:
        text += '\n🧱 Actualiza el sistema de la imagen; se comprueba al desplegar.'
    if pinned(body):
        text += ('\n📌 Cambia la versión fijada de una imagen (' + ', '.join(pinned(body))
                 + '): se baja y se arranca al desplegar.')
    if '**Cambio de paquete**' in body:
        text += '\n⚠️ Cambia un paquete por otro: prueba lo que lo usa antes de darlo por bueno.'
    if market:
        text += '\n➜ Intégrala con el mercado cerrado.'
    return text


def number(text):
    for pattern in (r'"version"\s*:\s*"v?', r'version v?', r'(?:^|\s)v?'):
        found = re.search(pattern + r'(\d+(?:\.\d+)+)', text)
        if found:
            return found.group(1)
    return None


def parts(version):
    return tuple(int(x) for x in re.findall(r'\d+', version))


def newer(latest, installed):
    return parts(latest) > parts(installed)


def github(name):
    url = f"https://api.github.com/repos/{APPS[name]['repo']}/releases/latest"
    request = urllib.request.Request(url, headers={'User-Agent': 'monitoring'})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)['tag_name'].lstrip('v')


@contextlib.contextmanager
def shared_lock(wait=True):
    """El mismo cerrojo que el análisis y los parches de las 04:00: nunca a la vez."""
    import fcntl  # solo existe en Linux
    with open('/run/analisis-cve.lock', 'w') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def now_or_never():
    """El cerrojo sin esperar: lanza BlockingIOError si alguien está trabajando."""
    return shared_lock(wait=False)


def automatic():
    return bool((CFG.get('sandbox') or {}).get('automatico'))


def keyboard(*buttons):
    return {'inline_keyboard': [[{'text': text, 'callback_data': data} for text, data in buttons]]}


class Untouched(RuntimeError):
    """Se ha parado antes de cambiar nada."""


STALE_HOURS = 72      # una base de Trivy con más horas sin actualizarse se avisa
WAIT = dict(wait=True)       # el nodo está cargado: la prueba se aplaza


class Service:
    order = dict(who='boton')         # quién ha pedido lo que se está haciendo

    def __init__(self, central, node, post, user, state, latest=github, lock=shared_lock,
                 sleep=time.sleep, save=lambda: None, hub=None, token='', box=None, quiet=None,
                 trylock=None, clock=time.time):
        self.central, self.node, self.post, self.user = central, node, post, user
        self.state, self.latest, self.lock, self.sleep, self.save = state, latest, lock, sleep, save
        self.hub, self.token, self.box = hub, token, box
        # con el nodo cargado, lo que necesita un clon espera al siguiente turno
        self.quiet = quiet or (lambda: ajustes.calm(CFG['carga']['maxima'], 0))
        self.said = []
        self.pushed = 0
        self.policy, self.outbox = central.rules(node), historial.Outbox()
        self.trylock, self.clock = trylock or (now_or_never if lock is shared_lock else lock), clock
        self.relayed, self.swept = 0, False

    def machines(self):
        """Los CT con agente y, al final, el de Monitoring."""
        return self.node.eligible() + self.node.monitoring()

    def permit(self, ct, kind, reason='', **data):
        return self.policy.permit(ct, kind, reason=reason, **self.facts(), **data)

    def facts(self):
        """Quién lo pide y, si estaba programado, la hora de ahora: puede haber esperado mucho."""
        order = dict(self.order)
        if 'base' in order:
            order['now'] = order.pop('base') + self.clock()
        return order

    def locked(self, ct):
        found = self.policy.blocks()
        return politicas.ALL in found or str(ct) in found

    # --- Telegram ---------------------------------------------------------

    def say(self, text, markup=None):
        self.said.append(text)
        body = dict(chat_id=self.user, text=text, parse_mode='HTML',
                    disable_web_page_preview=True)
        if markup:
            body['reply_markup'] = markup
        sent = self.post('sendMessage', body)
        return sent.get('message_id') if isinstance(sent, dict) else None

    def notify(self, text, markup=None):
        """Un resultado: se guarda antes de enviarlo y, si Telegram no contesta, se repite."""
        self.said.append(text)
        self.outbox.put(text, **({'botones': markup} if markup else {}))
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
            self.post(method, body)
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
                self.outbox.put(text, mensaje=message)

    def offer(self, kind, target, text, now, button='Actualizar', link='', **extra):
        ident = secrets.token_urlsafe(9)
        self.state.setdefault('offers', {})[ident] = dict(kind=kind, target=target, text=text,
                                                          made=now, confirm=False, **extra)
        self.save()
        markup = keyboard((button, 'a:' + ident))
        if link:
            markup['inline_keyboard'].append([{'text': 'Ver cambios en GitHub', 'url': link}])
        self.say(text, markup)

    # --- Lo que se aplica solo ----------------------------------------------

    def propose(self, kind, target, card, trial, now, button, pin):
        """La tarjeta de algo que se puede actualizar. Si pasó la prueba del clon y lo
        automático está puesto, queda programado; si no, espera al botón."""
        key, offers = f'{kind}:{target}', self.state.setdefault('offers', {})
        for ident in [i for i, o in offers.items() if (o['kind'], o['target']) == (kind, target)]:
            del offers[ident]
        passed = bool(trial) and trial['tested'] and trial['ok']
        no = self.policy.decide(self.offer_ct(dict(kind=kind, target=target)), kind, 'programada',
                                now=now, trial=passed)
        if not automatic() or not passed or no and no.code == 'excluido' \
                or self.state.get('vetoed', {}).get(key) == pin:
            return self.offer(kind, target, card + self.tested(trial), now, button)
        at = next_window(now)
        when = dt.datetime.fromtimestamp(at).strftime('%d/%m a las %H:%M')
        text = (card.replace('No se actualiza sola.\n', '') + self.tested(trial)
                + f'\n\n⏰ <b>Se aplicará sola el {when}.</b> No tienes que hacer nada; pulsa '
                  '«No aplicar» para frenarla.')
        ident = secrets.token_urlsafe(9)
        # Se programa después de entregar el aviso: si no llega, nadie podría frenarla.
        message = self.say(text, keyboard(('Aplicar ahora', 'a:' + ident), ('No aplicar', 'x:' + ident)))
        if not message:
            raise OSError('Telegram no ha confirmado el aviso')
        offers[ident] = dict(kind=kind, target=target, text=text, made=now, confirm=False, at=at,
                             pin=pin, message=message)
        self.save()

    def offer_ct(self, offer):
        if offer['kind'] == 'parches':
            return offer['target']
        known = DEPLOY if offer['kind'] in ('desplegar', 'reconstruir', 'imagen') else APPS
        return known.get(str(offer['target']).split('|')[0], {}).get('ct')

    def changed(self, offer):
        """¿Ha salido algo distinto de lo que se probó? None si no se puede saber."""
        name, _, image = str(offer['target']).partition('|')
        try:
            if offer['kind'] == 'app':
                return self.latest(name) != offer['pin']
            if offer['kind'] == 'imagen':
                return self.remote_digest(DEPLOY[name], image) != offer['pin']
        except (RuntimeError, ValueError, KeyError, OSError, IndexError, TypeError,
                subprocess.TimeoutExpired):
            return None
        return False

    LASTING = ('bloqueado', 'excluido', 'prueba')       # esperar unas horas no lo arregla

    def drain(self, now):
        """Atiende las pulsaciones que estuvieran esperando y dice si había alguna.

        Falla si no hay conexión con Telegram."""
        return bool(self.poll(now, wait=0))

    def run_due(self, now):
        """Aplica una de las programadas a las que les ha llegado la hora (una por vuelta,
        para que entre medias se atiendan los botones)."""
        offers = self.state.get('offers', {})
        for ident, offer in list(offers.items()):
            if 'at' not in offer:
                continue
            if not automatic():
                del offer['at']
                self.save()
                continue
            if now < offer['at']:
                continue
            title = html.escape(short(str(offer['target']).split('|')[0]))
            if now - offer['at'] > WINDOW:
                self.postpone(offer, title, now, offer.pop('waits', 'El bot no estaba disponible a su hora.'))
                continue
            if not offer.get('message'):        # de antes de exigir el aviso entregado
                self.forget(ident, offer)
                continue
            offer['waits'] = 'No había conexión con Telegram.'
            if self.drain(now):                 # quizá habías pulsado «No aplicar»: se empieza de nuevo
                return
            no = self.policy.decide(self.offer_ct(offer), offer['kind'], 'programada', now=now,
                                    at=offer['at'])
            if no and no.code in self.LASTING:
                del offer['at']
                self.save()
                why = 'Su equipo quedó para revisar a mano.' if no.code == 'bloqueado' else no.text
                self.notify(f'🟠 <b>{title}: no se aplica sola</b>\n{html.escape(why)}')
                continue
            if no:                              # se vuelve a mirar en la próxima vuelta
                offer['waits'] = no.text
                self.save()
                continue
            changed = self.changed(offer)
            if changed is None:
                offer['waits'] = 'No he podido comprobar que sea la que probé.'
                self.save()
            elif changed:
                self.forget(ident, offer)
                self.notify(f'🔵 <b>{title}: ha salido otra versión</b>\nNo aplico la que probé; '
                            'la pruebo de nuevo antes.')
            else:
                offer.pop('waits', None)
                del offers[ident]               # de un solo uso, antes de ejecutar
                self.save()
                self.run_offer(offer, offer['message'], now, ident)
                return

    SEEN = dict(app='app-', imagen='imagen-', reconstruir='reconstruir-', parches='parches-',
                desplegar='codigo-')

    def forget(self, ident, offer):
        """Como si no se hubiera ofrecido: se vuelve a probar y a avisar."""
        self.state.get('offers', {}).pop(ident, None)
        self.state.get('seen', {}).pop(self.SEEN.get(offer['kind'], '') + str(offer['target']), None)
        self.state['scanned'] = 0
        self.save()

    def postpone(self, offer, title, now, why):
        offer['at'] = next_window(now)
        self.save()
        when = dt.datetime.fromtimestamp(offer['at']).strftime('%d/%m a las %H:%M')
        self.notify(f'🟡 <b>{title}: no se ha aplicado esta noche</b>\n{html.escape(why)} '
                    f'Lo intento el {when}.')

    def run_offer(self, offer, where, now, scheduled=None):
        """Con «scheduled» (su identificador) nadie ha pulsado: le había llegado la hora."""
        self.state.get('vetoed', {}).pop(f"{offer['kind']}:{offer['target']}", None)
        self.state['running'] = dict(message=where, offer=offer)       # si se corta, se sabrá
        self.save()
        if where:
            self.edit(where, offer['text'] + '\n\n⏳ En marcha…')
        self.said = []
        self.order = dict(who='programada', at=offer['at'], base=now - self.clock()) if scheduled \
            else dict(who='boton')
        try:
            self.execute(offer, now)
        except politicas.Refused as no:         # ha dejado de poderse mientras esperaba su turno
            self.state.setdefault('offers', {})[scheduled] = dict(offer, waits=no.text)
            self.said = []
        finally:
            self.order = dict(who='boton')
        self.state.pop('running', None)
        self.save()
        if where and scheduled in self.state.get('offers', {}):
            self.edit(where, offer['text'], keyboard(('Aplicar ahora', 'a:' + scheduled),
                                                     ('No aplicar', 'x:' + scheduled)), sure=True)
        elif where:     # el primer mensaje es el resultado; la tarjeta deja de decir «En marcha»
            good = bool(self.said) and self.said[0].startswith('🟢')
            end = '✅ Terminado.' if good else '⚠️ Terminado con problemas: mira el resultado.'
            self.edit(where, offer['text'] + '\n\n' + end, sure=True)

    def recover(self, now):
        """Lo que un corte dejó a medias, si nadie está trabajando ahora mismo en el nodo."""
        card = self.state.pop('running', None)
        if card:
            offer = card['offer']
            if 'pin' in offer:          # la misma no se repite sola: se ofrece con botón
                self.state.setdefault('vetoed', {})[f"{offer['kind']}:{offer['target']}"] = offer['pin']
            self.forget('', offer)
            if card.get('message'):
                self.edit(card['message'], offer['text'] + '\n\n⚠️ Se cortó a medias: mira el aviso.',
                          sure=True)
        if self.swept and not self.policy.journal.open():
            return
        with contextlib.suppress(BlockingIOError), self.trylock():
            recuperacion.recover(self.node, self.policy, self.sleep, now)
            if self.box and not self.swept:
                self.box.sweep()        # un clon que quedó de un corte no se queda para siempre
            self.swept = True

    def due(self, key, value, now):
        """Cada cosa se avisa una vez; vuelve si cambia o pasa una semana.

        Solo se apunta con mark(), cuando la tarjeta ha salido de verdad.
        """
        seen = self.state.setdefault('seen', {})
        if value is None:
            seen.pop(key, None)
            return False
        return key not in seen or seen[key][0] != value or now - seen[key][1] >= REMIND

    def mark(self, key, value, now):
        self.state['seen'][key] = [value, now]
        self.save()     # si no, un reinicio repite la tarjeta

    # --- Qué hay pendiente --------------------------------------------------

    def installed(self, name):
        spec = APPS[name]
        return number(self.node.run(spec['ct'], 'sh', '-c', spec['version']))

    def pending(self, ct):
        self.node.refresh(ct)
        return self.central.security_details(self.node.simulation(ct))

    def fixed_by(self, ct, details):
        """Línea por paquete: versiones y, si el análisis lo sabe, qué fallos arregla."""
        fixes = {}
        try:
            text = self.node.read(ct, self.central.FINDINGS)
            for row in json.loads(text) if text else []:
                if str(row.get('fuente', '')).startswith('Trivy / '):
                    fixes.setdefault((row.get('paquete'), row.get('corregida')), []).append(
                        f"{row.get('cve')} ({row.get('prioridad')})")
        except (ValueError, KeyError, OSError, RuntimeError, subprocess.TimeoutExpired):
            fixes = {}
        lines = []
        for name, old, new in details[:8]:
            line = f'{name} {old} → {new}'.replace('  ', ' ')
            if fixes.get((name, new)):
                line += ' · ' + ', '.join(fixes[(name, new)][:3])
            lines.append(line)
        if len(details) > 8:
            lines.append(f'… y {len(details) - 8} más')
        return lines

    def scan(self, now):
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        offers = self.state.setdefault('offers', {})
        for ident in [i for i, o in offers.items()
                      if now - o['made'] > (PLANNED if 'at' in o else VALID)]:
            del offers[ident]
        self.new_storage(now)
        cts = {ct: name for ct, name in self.machines() if not self.locked(ct)}
        for ct, machine in cts.items():
            try:
                with self.lock():
                    details = self.pending(ct)
                    packages = [name for name, _, _ in details]
                    with politicas.grant(ct):
                        self.expire(ct, now)
            except errors as exc:
                print(f'CT {ct}: {exc}', file=sys.stderr, flush=True)
                continue
            value = ' '.join(sorted(packages)) or None
            if self.due(f'parches-{ct}', value, now):
                names = '\n'.join(self.fixed_by(ct, details))
                count = '1 parche' if len(packages) == 1 else f'{len(packages)} parches'
                self.offer('parches', ct, f'🟠 <b>{count} de seguridad</b>\n{html.escape(machine)}'
                                          f' (CT {ct})\n\n<blockquote>{html.escape(names)}'
                                          '</blockquote>', now)
                self.mark(f'parches-{ct}', value, now)
        for name, spec in APPS.items():
            if spec['ct'] not in cts:
                continue
            try:
                have = self.installed(name)
            except errors:
                have = None
            if not have:
                if self.due('ciega-' + name, 'si', now):
                    self.say(f"⚪ <b>{spec['title']}</b>\nNo puedo leer la versión instalada "
                             f"en el CT {spec['ct']}; no sé si está al día.")
                    self.mark('ciega-' + name, 'si', now)
                continue
            try:
                published = self.latest(name)
            except errors as exc:
                print(f'{name}: GitHub no contesta: {exc}', file=sys.stderr, flush=True)
                continue
            if self.due('app-' + name, published if newer(published, have) else None, now):
                card = (f"🔵 <b>Versión nueva · {spec['title']}</b>\nCT {spec['ct']}\n\n"
                        f'<blockquote>{have} → {published}</blockquote>')
                trial = self.rehearse_app(name, have)
                if trial is WAIT:
                    continue
                if self.failed(trial):
                    self.say(self.refusal(card, trial))
                else:
                    self.propose('app', name, card, trial, now, 'Actualizar', published)
                self.mark('app-' + name, published, now)
        self.state['scanned'] = now
        self.save()

    def new_storage(self, now):
        """Un almacén lleno puede dañar todos los CT a la vez: se avisa con tiempo."""
        try:
            rows = self.policy.usage('--content', 'rootdir', strict=False)
            root = self.node.host('df', '-P', '/').splitlines()[-1].split()[4]
            rows.append(('/', 'disco del nodo', float(root.rstrip('%'))))
        except politicas.ERRORS as exc:
            if self.due('almacen-ilegible', 'si', now):
                self.say('🟠 <b>No puedo leer el almacenamiento del nodo</b>\nMientras siga así no se '
                         f'cambia nada por si estuviera lleno.\n{html.escape(str(exc)[-150:])}')
                self.mark('almacen-ilegible', 'si', now)
            return
        self.due('almacen-ilegible', None, now)
        for name in dict.fromkeys(row[0] for row in rows):
            _, what, used = max((row for row in rows if row[0] == name), key=lambda row: row[2])
            level = 'lleno' if used >= politicas.STOP else 'poco' if used >= politicas.WARN else None
            if not self.due('almacen-' + name, level, now):
                continue
            effect = ('No se hacen snapshots, pruebas ni cambios hasta que baje.' if level == 'lleno' else
                      f'Al {politicas.STOP} % dejo de hacer snapshots, pruebas y cambios.')
            self.say(f"{'🔴' if level == 'lleno' else '🟠'} <b>Almacén {html.escape(name)} al {used:.0f} %</b>\n"
                     f'Se está llenando ({what}). {effect}\nLibera sitio: snapshots viejos, imágenes de '
                     'Docker sin usar o CT que ya no necesites.')
            self.mark('almacen-' + name, level, now)

    def expire(self, ct, now):
        limit = dt.datetime.fromtimestamp(now - KEEP).strftime('%Y%m%d%H%M')
        for name, made in re.findall(r'(antes_app_(\d{12}))', self.node.pct('listsnapshot', str(ct))):
            if made < limit and name not in self.state.get('keep', []):
                self.node.pct('delsnapshot', str(ct), name)
        for name in re.findall(r'\bsandbox_\d{9,}\b', self.node.pct('listsnapshot', str(ct))):
            self.node.pct('delsnapshot', str(ct), name)     # con el cerrojo cogido no hay prueba en marcha

    # --- Resumen de cierre ---------------------------------------------------

    def record(self, name, ok, text, now):
        if not self.state.get('done'):
            self.state['before'] = dict(self.state.get('review', {}))
        self.state.setdefault('done', []).append(dict(name=name, ok=ok, text=text, at=now))
        self.save()

    def review_again(self, now):
        """Tras desplegar, las cifras del repaso ya no valen: se pide otro."""
        ct = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        if ct is None:
            return
        with contextlib.suppress(RuntimeError, OSError, subprocess.TimeoutExpired):
            self.node.run(ct, 'systemctl', 'start', '--no-block', 'agente.service')
            self.state['awaiting'] = now

    def closing(self, now):
        done = self.state.get('done')
        if not done or now - done[-1]['at'] < 600:
            return
        if any(now - o['made'] <= VALID and 'at' not in o
               for o in self.state.get('offers', {}).values()):
            return
        since = self.state.get('awaiting')
        if since and self.state.get('reviewed', 0) <= since and now - since < 1800:
            return
        self.say(closing_card(done, self.state.get('before', {}), self.state.get('review', {}),
                              self.state.get('left', {})))
        for key in ('done', 'before', 'awaiting'):
            self.state.pop(key, None)
        self.save()

    # --- Agente de dependencias ---------------------------------------------

    def relay(self, now):
        """Recoge lo que ha hecho el CT de agentes y lo guarda en Loki, una sola vez."""
        ct = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        if ct is None:
            return
        reviewed = self.forward(ct, now, 'ultimo.json', 'relayed')
        if reviewed:
            self.state['review'] = totals(reviewed)
            self.state['reviewed'] = max(e.get('hora', 0) for e in reviewed)
            self.save()
        done = self.forward(ct, now, 'propuestas.json', 'proposed')
        impacts = [e for e in done if e.get('tipo') == 'afecta']
        done = [e for e in done if e.get('tipo') == 'propuesta']
        if done:
            self.state.setdefault('left', {}).update(
                {e.get('repo'): e.get('sin_arreglar', '') for e in done})
            self.save()
            done = [self.current(e) for e in done]
            self.say(digest(self.state.get('review', {}), done, impacts), links(done))

    def current(self, event):
        """Si la propuesta ya se integró a mano, que no pida revisarla."""
        spec = DEPLOY.get(event.get('repo'))
        found = re.search(r'/pull/(\d+)$', str(event.get('url')))
        if spec and found and self.hub:
            with contextlib.suppress(OSError, ValueError, KeyError):
                if self.hub('GET', f"/repos/{spec['repo']}/pulls/{found[1]}").get('merged'):
                    return dict(event, estado='integrado')
        return event

    def push(self, events, start):
        values = [[str(start + i), json.dumps(event, ensure_ascii=False)]
                  for i, event in enumerate(events)]
        self.node.run(MONITOR, 'sh', '-c',
                      'cd /opt/monitor-compose && exec docker compose exec -T collector '
                      'python -c "$1"', 'sh', PUSH,
                      input=json.dumps({'streams': [{'stream': {'job': 'infra_agente'},
                                                     'values': values}]}))

    # --- Proyectos propios con Docker ---------------------------------------

    def git(self, spec, command, timeout=300, **options):
        return self.node.run(spec['ct'], 'sh', '-c', self.inside(spec, command),
                             timeout=timeout, **options)

    def heads(self, spec):
        """Lo que hay en el CT y lo que hay en GitHub."""
        command = 'git fetch -q && echo $(git rev-parse HEAD) $(git rev-parse @{u})'
        if not self.token:
            return self.git(spec, command).split()
        # Por la entrada: no queda en el CT ni se ve en la lista de procesos.
        header = base64.b64encode(f'x-access-token:{self.token}'.encode()).decode()
        auth = ('read -r t && export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 '
                'GIT_CONFIG_KEY_0=http.https://github.com/.extraheader '
                'GIT_CONFIG_VALUE_0="AUTHORIZATION: Basic $t" && ')
        return self.git(spec, auth + command, input=header + '\n').split()

    # --- Pruebas en un clon -----------------------------------------------
    def rehearse(self, ct, plan):
        """Prueba el cambio en un clon sin red. Sin clon de pruebas configurado, no hace nada."""
        if not self.box:
            return None
        if not self.quiet():
            return WAIT
        with self.lock():
            try:
                with self.policy.permit(ct, 'prueba', 'prueba', 'antes de tocar el de verdad') as op:
                    trial = self.box.probe(ct, plan, op.step)
                    self.swept = not trial.get('left')      # lo que no se pudo borrar, se reintenta
                    op.finish('sin probar' if not trial['tested'] else 'probado' if trial['ok']
                              else 'no la supera', '; '.join(trial['notes']))
                    return trial
            except politicas.Refused:       # bloqueado o sin sitio: ya se ha avisado de eso
                return WAIT

    @staticmethod
    def failed(trial):
        return bool(trial) and trial['tested'] and not trial['ok']

    @staticmethod
    def tested(trial):
        """La línea de la tarjeta: qué se probó y cómo salió."""
        if not trial:
            return ''
        if not trial['tested']:
            return '\n\n⚠️ <b>Sin probar</b>: ' + html.escape(' '.join(trial['notes']))[:300]
        return (f"\n\n🧪 <b>Probado en un clon sin red</b>: arranca y responde · "
                f"{trial['minutes']} min")

    @staticmethod
    def refusal(card, trial):
        reasons = html.escape('; '.join(trial['notes']))[:600]
        return (card.split('\n\n')[0] + '\n\n🔴 <b>No se actualiza.</b> La prueba en un clon ha '
                f'fallado y el CT real no se ha tocado:\n<blockquote>{reasons}</blockquote>')

    def inside(self, spec, command):
        """La orden tal como se ejecuta dentro del CT del proyecto, en su carpeta."""
        trust = ''
        if spec.get('foreign'):     # carpeta de otro usuario: se confía solo en esta orden
            trust = f'git() {{ command git -c safe.directory={spec["folder"]} "$@"; }}; '
        return f"cd {spec['folder']} && {trust}{command}"

    def databases(self, spec):
        """Los contenedores del proyecto que son un servidor de base de datos."""
        listed = self.git(spec, "docker inspect --format '{{.Name}} {{json .Config.Cmd}}' "
                                '$(docker compose ps -q)')
        found = []
        for line in listed.split('\n'):
            container, _, command = line.strip().lstrip('/').partition(' ')
            try:
                first = str((json.loads(command) or [''])[0]).rsplit('/', 1)[-1]
            except (ValueError, TypeError, KeyError, IndexError):
                continue
            if first in self.central.DATABASES and re.fullmatch(r'[\w.-]+', container):
                found.append((container, first))
        return found

    @staticmethod
    def copy_line(copies, now):
        """Qué bases se han copiado y cuándo, sin rutas: se leen en el móvil."""
        if not copies:
            return ''
        names = [re.sub(r'^ct\d+\.|\.\d{14}\.\w+\.gz$', '', Path(c).name) for c in copies]
        more = f' y {len(names) - 3} más' if len(names) > 3 else ''
        when = dt.datetime.fromtimestamp(now).strftime('%d/%m %H:%M')
        return f'\nCopia de la base: {", ".join(names[:3])}{more} ({when})'

    @staticmethod
    def undo_line(now):
        limit = dt.datetime.fromtimestamp(now + KEEP).strftime('%d/%m %H:%M')
        return f'\nMarcha atrás: snapshot hasta el {limit}'

    def database_note(self, ct):
        """Para la tarjeta: qué bases hay en el CT, dicho tras mirarlo."""
        unknown = 'No he podido comprobar si hay base de datos; si la hay, antes se guarda una copia.'
        if ct is None:
            return unknown
        try:
            found = self.central.databases(self.node, ct)
        except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired):
            return unknown
        if not found:
            return 'Sin base de datos: no hace falta copia.'
        return (f'Tiene base de datos ({self.central.describe(found)}): antes se guarda una copia '
                'en el nodo.')

    def tables(self, spec):
        """Cuántas tablas responde cada base; None si no contesta."""
        counts = {}
        for container, server in self.databases(spec):
            try:
                answer = self.node.run(spec['ct'], 'docker', 'exec', container, 'sh', '-c',
                                       self.central.DATABASES[server][1])
                counts[container] = int(answer.strip())
            except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired):
                counts[container] = None
        return counts

    def lost(self, spec, before):
        """Espera a que las bases contesten y avisa si alguna tiene menos tablas que antes."""
        errors = (RuntimeError, OSError, subprocess.TimeoutExpired)
        for attempt in range(20):
            try:
                now = self.tables(spec)
            except errors:
                now = {}
            waiting = [c for c in before if now.get(c) is None]
            if not waiting:
                break
            self.sleep(15)
        reasons = [f'la base de {c} no responde' for c in waiting]
        reasons += [f'la base de {c} tiene {now[c]} tablas y antes tenía {n}'
                    for c, n in before.items() if n is not None and now.get(c) is not None
                    and now[c] < n]
        return reasons

    def healthy(self, spec, clone):
        """Lo que se mira en un clon: que arranque y que las bases sigan enteras."""
        copy = dict(spec, ct=clone)
        reasons = self.started(copy)
        if reasons:
            return reasons
        try:
            before = self.tables(spec)     # la real solo se lee
        except (RuntimeError, OSError, subprocess.TimeoutExpired):
            before = {}
        return self.lost(copy, before)

    def rehearse_app(self, name, have):
        spec = APPS[name]
        raised, _ = self.resources(spec['ct'], name) if self.box else ([], [])

        def check(clone):
            try:
                new = number(self.node.run(clone, 'sh', '-c', spec['version']))
            except (RuntimeError, subprocess.TimeoutExpired):
                new = None
            problems = [] if new and newer(new, have) else [f'la versión sigue en {have}']
            return problems + self.active(dict(spec, ct=clone))

        return self.rehearse(spec['ct'], dict(online=[spec['update']], services=spec['services'],
                                              resources=raised, check=check))

    def rehearse_pull(self, name, spec, pull):
        sha = pull['head']['sha']
        if pull.get('title') not in RISKY or not re.fullmatch(r'[0-9a-f]{3,40}', sha):
            return None
        day = dt.datetime.now().strftime('%Y-%m-%d')

        def check(clone):
            if not spec.get('url'):
                return []
            local = urllib.parse.urlsplit(spec['url'])
            host = f'localhost:{local.port}' if local.port else 'localhost'
            return self.pages(dict(spec, ct=clone, url=local._replace(netloc=host).geturl()), 3)

        raised, _ = self.resources(spec['ct'], name)
        return self.rehearse(spec['ct'], dict(resources=raised,
            online=[self.inside(spec, f'git checkout -q {sha}'),
                    self.inside(spec, f"docker compose build --pull --build-arg PARCHES={day} "
                                      f"{spec['service']}")],
            start=[self.inside(spec, 'docker compose up -d')], check=check))

    def rehearse_image(self, name, spec):
        def check(clone):
            return self.healthy(spec, clone)

        raised, _ = self.resources(spec['ct'], name)
        return self.rehearse(spec['ct'], dict(
            resources=raised, online=[self.inside(spec, 'docker compose pull')],
            start=[self.inside(spec, 'docker compose up -d')], check=check))

    def new_fixes(self, now):
        """Fallos críticos sin corrección: avisa el día que se publica una."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        first = 'waiting' not in self.state
        waiting = self.state.setdefault('waiting', {})
        out = []
        for ct, name in self.node.eligible():
            try:
                text = self.node.read(ct, self.central.FINDINGS)
                if text is None:
                    continue        # sin datos no se olvida lo que se esperaba
                rows = [r for r in json.loads(text) if r.get('prioridad') == 'critica'
                        and str(r.get('fuente', '')).startswith('Trivy / ')]
            except errors:
                continue
            before, pending = waiting.get(str(ct), []), []
            for row in rows:
                source = row['fuente'].removeprefix('Trivy / ')
                ident = f"{source}|{row['cve']}"
                if row.get('corregida', '—') == '—':
                    pending.append(ident)
                elif ident in before:
                    if source == self.central.SYSTEM:
                        how = ('usa el botón de parches' if ct in self.central.NEVER_PATCH
                               else 'entra con los parches de las 04:00')
                    else:
                        how = 'vuelve a desplegar o actualiza la imagen'
                    out.append(f"• {name} · {row['paquete']} → {row['corregida']} ({row['cve']}): {how}")
            waiting[str(ct)] = sorted(set(pending))
        total = sum(map(len, waiting.values()))
        if first and total:
            many = 'fallo crítico' if total == 1 else 'fallos críticos'
            self.say(f'⏳ Hay {total} {many} sin corrección publicada. Te avisaré cuando salga.')
        if out:
            more = f'\n… y {len(out) - 15} más en el panel 06.' if len(out) > 15 else ''
            self.say('🩹 <b>Ya hay corrección</b>\n' + html.escape('\n'.join(out[:15])) + more)
        self.save()

    @staticmethod
    def kev_advice(found):
        """En una línea, si hay que hacer algo con lo que se está avisando."""
        hows = {how for entry in found.values() for how in entry['how']}
        if len(hows) > 1:
            return 'mira el arreglo de cada uno.'
        how = hows.pop()
        if how.startswith('sin corrección'):
            none = 'ninguno tiene' if len(found) > 1 else 'no tiene'
            return f'nada todavía, {none} corrección. Te aviso cuando salga.'
        if how.startswith('entra'):
            return 'nada, entra solo con los parches de las 04:00.'
        if how.startswith('usa'):
            return 'usa el botón de parches.'
        return 'espera la tarjeta con botón de la imagen nueva.'

    @staticmethod
    def kev_entry(cve, entry):
        """Un CVE: dónde está, cómo se arregla y dónde consultarlo."""
        text = (f"<b>{html.escape(str(cve))}</b>\n{html.escape(str(entry['package']))}\n\n"
                f"📍 <b>Dónde ({len(entry['where'])}):</b> {html.escape(', '.join(entry['where']))}\n"
                f"🔧 <b>Arreglo:</b> {html.escape('; '.join(entry['how']))}")
        if re.fullmatch(r'CVE-\d{4}-\d{4,7}', str(cve)):
            text += (f'\n<a href="https://osv.dev/vulnerability/{cve}">OSV</a> · '
                     f'<a href="https://nvd.nist.gov/vuln/detail/{cve}">NVD</a> · '
                     '<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
                     f'?search_api_fulltext={cve}">CISA</a> de {cve}')
        return text

    def evidence(self, web, project, spec):
        """Pruebas de solo lectura del CT del proyecto: estado, errores recientes y rutas con 5xx."""
        ct = spec['ct']
        listing = self.node.run(ct, 'sh', '-c', "docker ps -a --format '{{.Names}} {{.Status}}'")
        parts = [f'Web: {web} (proyecto {project})', '== Contenedores', listing.strip()]
        names = [line.split()[0] for line in listing.splitlines()
                 if line.strip() and re.fullmatch(r'[\w.-]+', line.split()[0])]
        for name in names:
            errors = self.node.run(
                ct, 'sh', '-c', f'docker logs --since 15m --tail 300 {name} 2>&1 | '
                                'grep -iE "error|fail|fatal|exception|denied|refused|timeout" | tail -15')
            if errors.strip():
                parts += [f'== Errores recientes · {name}', errors.strip()]
            routes = self.node.run(
                ct, 'sh', '-c', f'docker logs --since 10m {name} 2>&1 | grep -E "\\" 5[0-9][0-9] " | '
                                "sed -E 's/^.*\"([A-Z]+) ([^ ?\"]*)[^\"]*\" (5[0-9][0-9]) .*$/\\1 \\2 \\3/' | "
                                'sort | uniq -c | sort -rn | head -10')
            if routes.strip():
                parts += [f'== Rutas con 5xx · {name}', routes.strip()]
        return redact('\n'.join(parts))

    def owner(self, web):
        """(nombre, CT) de lo que hay detrás de una web: lo que diga `webs` o, si no, a dónde apunta."""
        if WEBS.get(web) in DEPLOY:
            return WEBS[web], DEPLOY[WEBS[web]]['ct']
        if not re.fullmatch(r'[\w.-]+', str(web)):
            return None
        query = urllib.parse.quote(f'infra_web{{web="{web}"}}', safe='')
        try:
            target = json.loads(self.node.run(
                MONITOR, 'docker', 'exec', 'infra-monitor-prometheus-1', 'wget', '-qO-',
                f'http://localhost:9090/api/v1/query?query={query}', timeout=30)
            )['data']['result'][0]['metric']['destino']
        except (ValueError, KeyError, IndexError):
            return None
        address = target.rsplit(':', 1)[0]
        for ct, name in self.node.eligible():
            if ct == MONITOR:
                continue
            with contextlib.suppress(RuntimeError, OSError, subprocess.TimeoutExpired):
                if address in self.node.run(ct, 'hostname', '-I').split():
                    return name, ct
        return None

    def diagnose(self, now):
        """Un 5xx nuevo en una web publicada: la IA del CT de agentes mira el porqué y lo cuenta."""
        if not DIAGNOSE:
            return
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        try:
            text = self.node.read(MONITOR, SUSPECTS)
            items = json.loads(text).get('investigar', []) if text else []
        except errors:
            return
        agents = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        day = dt.datetime.fromtimestamp(now).strftime('%Y-%m-%d')
        spent = self.state.setdefault('diagnoses', {})
        if spent.get('day') != day:
            spent.update(day=day, n=0)
        for item in sorted(items, key=lambda i: i.get('hora', 0)):
            when = item.get('hora', 0)
            if when <= self.state.get('diagnosed', 0) or now - when > 3600:
                continue
            self.state['diagnosed'] = when          # de una vez: si falla no se repite
            self.save()
            try:
                found = self.owner(item.get('web')) if agents is not None \
                    and spent['n'] < DIAGNOSES_PER_DAY else None
                if not found:
                    print(f"Sin diagnóstico para {item.get('web')}", file=sys.stderr, flush=True)
                    continue
                spent['n'] += 1
                project, ct = found
                answer = self.node.run(agents, 'python3', '/opt/agente/propuesta.py', 'diagnosticar',
                                       input=self.evidence(item['web'], project, {'ct': ct}),
                                       timeout=180).strip()
            except errors as exc:
                print(f'Diagnóstico de {item.get("web")}: {str(exc)[-200:]}', file=sys.stderr,
                      flush=True)
                continue
            if answer:
                text = (f'🤖 <b>Diagnóstico · {html.escape(item["web"])}</b>\n'
                        f'{html.escape(answer[:1200])}\n\n<i>Hipótesis de la IA con los errores '
                        'de la app, sin IP ni correos. Puede equivocarse.</i>')
                if not (FIXABLE.search(answer) and DEPLOY.get(project, {}).get('repo')):
                    self.say(text)
                elif ARREGLO_AUTO and spent.get('fixes', 0) < FIXES_PER_DAY:
                    spent['fixes'] = spent.get('fixes', 0) + 1
                    self.save()
                    message = self.say(text)        # el diagnóstico sale ya; el PR tarda minutos
                    try:
                        block, markup = self.remedy_result(project, answer)
                    except errors as exc:
                        block, markup = ('🔴 <b>Sin arreglo</b>\n' + html.escape(str(exc)[-200:]),
                                         None)
                    if message:
                        self.edit(message, text + '\n\n' + block, markup)
                    else:
                        self.say(block, markup)
                else:
                    self.offer('arreglo', project, text, now, button='Proponer arreglo',
                               diagnostico=answer[:1500])

    def new_copy_failures(self, now):
        """La copia de las 04:00 apunta lo que no ha podido copiar; aquí se cuenta, una vez."""
        try:
            left = json.loads(Path(self.central.COPIES, 'fallos.json').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return
        if left.get('fallos') and self.state.get('copias') != left.get('fecha'):
            self.say('🔴 <b>Copia de base de datos fallida</b>\n'
                     + html.escape('\n'.join(left['fallos'][:8])))
            self.state['copias'] = left.get('fecha')
            self.save()

    def new_exploited(self, now):
        """Avisa de la base de datos vieja y de los CVE de tus equipos que se están explotando."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        try:
            intel, age = self.node.intelligence()
            kev = intel.kev()
        except (AttributeError,) + errors:
            return
        if self.due('bd-vieja', 'si' if age is not None and age > STALE_HOURS else None, now):
            self.say(f'🟠 <b>La base de vulnerabilidades está vieja</b>\nLleva {age} h sin '
                     'actualizarse: lo que el análisis da por limpio puede no serlo. Revisa que el CT de '
                     'Monitoring tenga salida a Internet.')
            self.mark('bd-vieja', 'si', now)
        if kev is None:
            return
        before = set(self.state.setdefault('kev2', []))    # «CVE|CT»: un equipo nuevo con el mismo CVE avisa
        told = set(before)
        found = {}
        for ct, name in self.node.eligible():
            try:
                text = self.node.read(ct, self.central.FINDINGS)
                rows = json.loads(text) if text else []
            except errors:
                continue
            for row in rows:
                cve, source = row.get('cve'), str(row.get('fuente', '')).removeprefix('Trivy / ')
                if cve not in kev or f'{cve}|{ct}' in before:
                    continue
                told.add(f'{cve}|{ct}')
                if row.get('corregida', '—') == '—':
                    how = 'sin corrección publicada todavía; te aviso cuando salga'
                elif source == self.central.SYSTEM:
                    how = ('usa el botón de parches' if ct in self.central.NEVER_PATCH
                           else 'entra con los parches de las 04:00')
                else:
                    how = 'se arregla con una imagen nueva; te llegará una tarjeta con botón'
                entry = found.setdefault(cve, dict(package=row.get('paquete'), where=[], how=[]))
                place = name if source == self.central.SYSTEM else f'{name} · {source}'
                if place not in entry['where']:
                    entry['where'].append(place)
                if how not in entry['how']:
                    entry['how'].append(how)
        if found:
            out = [self.kev_entry(cve, entry) for cve, entry in found.items()]
            more = f'\n\n… y {len(out) - 6} más.' if len(out) > 6 else ''
            count = '1 fallo que ya se explota' if len(out) == 1 else f'{len(out)} fallos que ya se explotan'
            self.say(f'🟠 <b>{count}</b>\n'
                     f'<b>Qué hacer:</b> {self.kev_advice(found)}\n'
                     '<i>Otros atacantes ya los usan (catálogo KEV de CISA); no significa que te estén '
                     'atacando.</i>\n\n' + '\n\n'.join(out[:6]) + more)
            self.state['kev2'] = sorted(told)
            self.save()

    def remote_digest(self, spec, image):
        remote = self.git(spec, 'docker buildx imagetools inspect --format '
                                f"'{{{{json .Manifest}}}}' '{image}'")
        return json.loads(remote)['digest']

    def new_images(self, now):
        """Imágenes de terceros (bases de datos y demás) con versión nueva. Solo avisa."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        self.state.pop('images', None)      # antes se avisaba una sola vez
        for name, spec in DEPLOY.items():
            if self.locked(spec['ct']):
                continue
            try:
                running = self.git(spec, "docker inspect --format '{{.Config.Image}}' "
                                         '$(docker compose ps -q)').split()
            except errors as exc:
                print(f'imágenes de {name}: {type(exc).__name__}', file=sys.stderr, flush=True)
                continue
            for image in sorted(set(running)):
                if '@' in image or not re.fullmatch(r'[\w./:-]+', image):
                    continue            # fijada a propósito
                try:
                    local = self.git(spec, "docker image inspect --format "
                                           f"'{{{{json .RepoDigests}}}}' '{image}'")
                    digests = [d.split('@')[1] for d in json.loads(local) or []]
                    if not digests:     # construida aquí: la renueva el despliegue
                        continue
                    digest = self.remote_digest(spec, image)
                except errors + (IndexError, TypeError):
                    continue
                key = f'{name}|{image}'
                if self.due('imagen-' + key, None if digest in digests else digest, now):
                    card = (f'🔵 <b>{html.escape(short(name))}: imagen nueva</b>\n'
                            f'<code>{html.escape(image)}</code>\nNo se actualiza sola.\n'
                            f'{html.escape(self.database_note(spec["ct"]))}')
                    trial = self.rehearse_image(name, spec)
                    if trial is WAIT:
                        continue
                    if self.failed(trial):
                        self.say(self.refusal(card, trial))
                    elif trial:
                        self.propose('imagen', f'{name}|{image}', card, trial, now,
                                     'Actualizar la imagen', digest)
                    else:
                        self.say(card)
                    self.mark('imagen-' + key, digest, now)
        self.save()

    def new_rebuilds(self, now):
        """Imágenes propias viejas con fallos ya corregidos: se ofrece construirlas de nuevo."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        cts = dict(self.node.eligible())
        for name, spec in DEPLOY.items():
            if spec['ct'] not in cts or self.locked(spec['ct']):
                continue
            try:
                count = self.stale(spec, now)
            except errors + (IndexError, TypeError) as exc:
                print(f'reconstruir {name}: {type(exc).__name__}', file=sys.stderr, flush=True)
                continue
            if count is None or not self.due('reconstruir-' + name, 'si' if count else None, now):
                continue
            card = (f'🔵 <b>{html.escape(short(name))}: reconstruir</b>\n\n'
                    f'Su imagen tiene {count} fallos críticos o altos con corrección publicada. '
                    'Reconstruirla trae la base y el sistema al día; los que vengan dentro de la '
                    'propia base pueden seguir.')
            trial = self.rehearse_rebuild(name, spec, now)
            if trial is WAIT:
                continue
            if self.failed(trial):
                self.say(self.refusal(card, trial))
            else:
                self.propose('reconstruir', name, card, trial, now, 'Reconstruir', 'si')
            self.mark('reconstruir-' + name, 'si', now)
        self.save()

    def stale(self, spec, now):
        """Fallos con corrección en las imágenes propias de más de una semana.

        None si ahora no toca mirarlo: hay código sin desplegar, que ya reconstruye."""
        have, published = self.heads(spec)
        if have != published:
            return None
        running = self.git(spec, "docker inspect --format '{{.Name}} {{.Config.Image}}' "
                                 f"$(docker compose ps -q {spec['service']})")
        old = set()
        limit = dt.datetime.fromtimestamp(now - REMIND).strftime('%Y-%m-%d')
        for line in running.split('\n'):
            container, _, image = line.strip().lstrip('/').partition(' ')
            if not re.fullmatch(r'[\w./:-]+', image):
                continue
            digests = self.git(spec, "docker image inspect --format "
                                     f"'{{{{json .RepoDigests}}}}' '{image}'")
            if json.loads(digests):     # de terceros: la lleva new_images
                continue
            made = self.git(spec, f"docker image inspect --format '{{{{.Created}}}}' '{image}'")
            if made.strip()[:10] < limit:
                old.add(container)
        text = self.node.read(spec['ct'], self.central.FINDINGS)
        return sum(1 for row in (json.loads(text) if text else [])
                   if str(row.get('fuente', '')).removeprefix('Trivy / ') in old
                   and row.get('corregida', '—') != '—'
                   and row.get('prioridad') in ('critica', 'alta'))

    @staticmethod
    def rebuild_command(spec, now):
        day = dt.datetime.fromtimestamp(now).strftime('%Y-%m-%d')
        return f"docker compose build --pull --no-cache --build-arg PARCHES={day} {spec['service']}"

    def rehearse_rebuild(self, name, spec, now):
        def check(clone):
            return self.healthy(spec, clone)

        raised, _ = self.resources(spec['ct'], name)
        return self.rehearse(spec['ct'], dict(
            resources=raised, online=[self.inside(spec, self.rebuild_command(spec, now))],
            start=[self.inside(spec, 'docker compose up -d')], check=check))

    def projects(self, now):
        """Ofrece integrar lo que propone el agente o desplegar lo ya integrado."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        cts = dict(self.node.eligible())
        for name, spec in DEPLOY.items():
            if spec['ct'] not in cts:
                continue
            try:
                self.project(name, spec, now)
            except errors as exc:
                print(f'{name}: {exc}', file=sys.stderr, flush=True)

    def project(self, name, spec, now):
        pulls = self.hub('GET', f"/repos/{spec['repo']}/pulls?state=all&sort=created"
                                '&direction=desc&per_page=30') if self.hub else []
        ours = [p for p in pulls if p['head']['ref'].startswith('agente/')]
        have, published = self.heads(spec)
        changes = []
        if have != published:
            changes = [c for c in self.git(spec, f'git log --format=%s {have}..{published}')
                       .split('\n') if c]     # vacío: el CT va por delante
        waiting = [p for p in ours if p['state'] == 'open']
        for pull in waiting + [p for p in ours[:1] if p not in waiting]:
            self.track(name, pull, have == published, now)
        self.note('codigo:' + name, len(changes), now,
                  dict(tipo='codigo', repo=name, sin_desplegar=len(changes),
                       url=f"https://github.com/{spec['repo']}/commits"))   # fija: una serie
        if self.locked(spec['ct']):
            return
        if waiting:
            pull = waiting[0]
            sha = pull['head']['sha']
            if self.due('pr-' + name, sha, now):
                card = proposal(name, pull, spec.get('market'))
                trial = self.rehearse_pull(name, spec, pull)
                if trial is WAIT:
                    return
                if self.failed(trial):
                    self.say(self.refusal(card, trial))
                else:
                    self.offer('desplegar', name, card + self.tested(trial), now,
                               'Integrar y desplegar', pull['html_url'], pull=pull['number'], sha=sha)
                self.mark('pr-' + name, sha, now)
            return
        if self.due('codigo-' + name, published if changes else None, now):
            self.offer('desplegar', name, undeployed(name, spec['ct'], changes, ours),
                       now, 'Desplegar')
            self.mark('codigo-' + name, published, now)

    def track(self, name, pull, current, now):
        url = pull['html_url']
        state = 'pr' if pull['state'] == 'open' else \
            'integrado' if pull.get('merged_at') else 'descartado'
        before = self.state.get('tracked', {}).get(url, [None])[0]
        if state == 'integrado' and (current or before == STEPS['desplegado']):
            state = 'desplegado'
        step = STEPS[state]
        self.note(url, step, now, dict(tipo='ciclo', repo=name, url=url, paso=step,
                                       titulo=pull.get('title', ''),
                                       abierta=int(state == 'pr')))

    def note(self, key, value, now, event):
        """Se anota al cambiar y una vez al día, para que el panel no lo pierda."""
        tracked = self.state.setdefault('tracked', {})
        old = tracked.get(key)
        if old and old[0] == value and now - old[2] < 86400:
            return
        since = old[1] if old and old[0] == value else int(now)
        self.pushed += 1
        self.push([dict(event, desde=since, hora=int(now))],
                  int(now) * 10 ** 9 + 3000 + self.pushed)
        tracked[key] = [value, since, int(now)]
        self.save()

    def images(self, spec):
        """Las imágenes en marcha y su nombre, para poder volver a ellas."""
        command = ("docker inspect --format '{{.Image}} {{.Config.Image}}' "
                   f"$(docker compose ps -q {spec['service']})")
        try:
            lines = self.git(spec, command).split('\n')
        except (RuntimeError, OSError, subprocess.TimeoutExpired):
            return []
        return sorted({tuple(line.split()) for line in lines if len(line.split()) == 2})

    def started(self, spec):
        """Espera hasta cinco minutos a que el contenedor quede sano."""
        command = (f"docker inspect --format '{{{{.State.Status}}}} "
                   f"{{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{end}}}}' "
                   f"$(docker compose ps -q {spec['service']})")
        state = ''
        for _ in range(20):
            self.sleep(15)
            states = [x.strip() for x in self.git(spec, command).strip().split('\n')]
            if all(x in ('running', 'running healthy') for x in states):
                return []
            state = ', '.join(states)
        return [f'el contenedor queda «{state}»']

    def pages(self, spec, attempts=1):
        """La página de «url» y sus propios ficheros js y css responden desde dentro del CT."""
        url = spec['url']

        def ask(target, *extra):
            return self.node.run(spec['ct'], 'curl', '-fsS', '--max-time', '10', *extra, target)

        for attempt in range(attempts):
            if attempt:
                self.sleep(10)
            target = url
            try:
                page = ask(url)
                for found in re.findall(r'(?:src|href)="([^"]+\.(?:js|css))"', page)[:6]:
                    target = urllib.parse.urljoin(url, found)
                    if urllib.parse.urlsplit(target).netloc == urllib.parse.urlsplit(url).netloc:
                        ask(target, '-o', '/dev/null')
                return []
            except (RuntimeError, OSError, subprocess.TimeoutExpired):
                pass
        return [f'{target} no responde']

    # --- Cambiar un CT --------------------------------------------------------

    def change(self, ct, kind, reason, work):
        """Lo común a todo cambio: cerrojo, permiso y cierre.

        «work» hace el cambio y devuelve (color, texto, datos para el historial). Con 🔴 el CT
        queda bloqueado, y su tarjeta la manda deliver()."""
        with self.lock(), self.permit(ct, kind, reason) as op:
            try:
                dot, text, data = work(op)
            except Untouched as exc:
                dot, text, data = '🟠', f'{exc} No se ha tocado.', {}
            if dot == '🔴':
                self.policy.review(op, text, **data)
            else:
                op.finish('sin cambios' if not op.changed else 'hecho' if dot == '🟢' else 'deshecho',
                          text, **data)
        return dot, text

    def tell(self, dot, head, text, name, now):
        """Cuenta el resultado de un cambio y lo apunta para el resumen de cierre."""
        self.record(name, dot == '🟢', text, now)
        if dot == '🔴':
            self.said.append('🔴')      # la tarjeta del bloqueo ya lo explica
            self.deliver()
        else:
            self.notify(f'{dot} <b>{head}</b>\n{html.escape(text)}')

    def copied(self, spec, projects=True):
        """Copia de las bases y cuántas tablas tienen; sin copia no se sigue."""
        if self.node.free_mb(spec['ct']) < spec['space']:
            raise Untouched(f"Sin espacio: hacen falta {spec['space']} MB libres en el CT {spec['ct']}.")
        try:
            copies = self.central.backup(self.node, spec['ct'])
            return copies, self.tables(spec) if copies and projects else {}
        except politicas.ERRORS as exc:
            raise Untouched(f'No se ha podido copiar la base de datos ({str(exc)[-200:]}).') from exc

    def secured(self, op, ct, now, copies):
        """Apunta cómo está el CT y le hace un snapshot. A partir de aquí ya se puede cambiar."""
        before = self.node.health(ct)
        snapshot = 'antes_app_' + dt.datetime.fromtimestamp(now).strftime('%Y%m%d%H%M')
        op.step('snapshot', snapshot=snapshot, copias=[Path(copy).name for copy in copies])
        try:
            self.node.snapshot(ct, snapshot)
        except politicas.ERRORS as exc:
            self.central.tidy(self.node.remove, ct, snapshot)       # por si quedó a medio hacer
            raise Untouched(f'No se ha podido hacer el snapshot ({str(exc)[-200:]}).') from exc
        op.step('cambio', antes=recuperacion.packed(before))
        return before, snapshot

    def settled(self, ct, before, extra=None):
        return recuperacion.settled(self.node, ct, before, self.sleep, extra)

    def kept(self, snapshot, **data):
        """Tras volver atrás, el snapshot se guarda: la base de datos no ha retrocedido."""
        self.state.setdefault('keep', []).append(snapshot)
        return dict(snapshot=snapshot, **data)

    def deploy(self, offer, now):
        name, rebuild = offer['target'], offer.get('kind') == 'reconstruir'
        spec = DEPLOY[name]
        reason = ('reconstruir la imagen con sus arreglos' if rebuild else
                  f"propuesta {offer['pull']}" if offer.get('pull') else 'código nuevo')
        dot, text = self.change(spec['ct'], offer.get('kind') or 'desplegar', f'{name}: {reason}',
                                lambda op: self.deploying(op, spec, offer, rebuild, now))
        self.tell(dot, name, text, name, now)
        good = dot == '🟢'
        if good:
            self.review_again(now)
        url = f"https://github.com/{spec['repo']}/pull/{offer['pull']}" if offer.get('pull') else ''
        try:                    # el aviso ya salió; el panel es secundario
            if not rebuild:     # reconstruir no es una propuesta del agente
                self.push([dict(tipo='propuesta', repo=name, estado='desplegado' if good else 'fallo',
                                url=url, motivo='' if good else text, hora=int(now))],
                          int(now) * 10 ** 9 + 2000)
            if good:            # las tablas del panel, sin esperar a la ronda
                self.project(name, spec, now)
        except politicas.ERRORS as exc:
            print(f'panel: {exc}', file=sys.stderr, flush=True)

    def deploying(self, op, spec, offer, rebuild, now):
        errors = (RuntimeError, OSError, subprocess.TimeoutExpired)
        ct, name, service, pins = spec['ct'], offer['target'], spec['service'], []
        if self.git(spec, 'git status --porcelain --untracked-files=no').strip():
            raise Untouched(f"Hay cambios hechos a mano en {spec['folder']}.")
        copies, tables = self.copied(spec)
        saved = self.copy_line(copies, now)
        if offer.get('pull'):
            path = f"/repos/{spec['repo']}/pulls/{offer['pull']}"
            pull = self.hub('GET', path)
            if not pull.get('merged'):
                if pull['state'] != 'open' or pull['head']['sha'] != offer['sha']:
                    raise Untouched('La propuesta ha cambiado desde el aviso.')
                self.hub('PUT', path + '/merge', {'sha': offer['sha']})
            pins = pinned(pull.get('body') or '')
        have, published = self.heads(spec)
        if have == published and not rebuild:
            return '🟢', 'Ya estaba desplegado. No se ha tocado.', {}
        # Solo se exige lo que ya respondía antes de tocar nada.
        web = bool(spec.get('url')) and not self.pages(spec)
        before, snapshot = self.secured(op, ct, now, copies)
        every = ' '.join([service] + pins)      # el servicio y las imágenes fijadas que cambian
        whole, up = dict(spec, service=every), f'docker compose up -d {every}'

        def working():
            return self.started(whole) or self.lost(spec, tables) or (self.pages(spec, 3) if web else []) \
                or self.settled(ct, before)

        with self.boost(ct, name, op):
            images = self.images(whole)
            try:
                if rebuild:     # el mismo código, sin caché: también se repite el «upgrade»
                    self.git(spec, self.rebuild_command(spec, now), timeout=3600)
                else:
                    self.git(spec, 'git merge --ff-only @{u}')
                    # «--pull»: la imagen base al día, con sus fallos corregidos.
                    day = dt.datetime.fromtimestamp(now).strftime('%Y-%m-%d')
                    self.git(spec, f'docker compose build --pull --build-arg PARCHES={day} '
                                   f'{service}', timeout=3600)
                if pins:
                    self.git(spec, 'docker compose pull ' + ' '.join(pins), timeout=3600)
            except errors as exc:
                self.git(spec, f'git reset --hard {have}')
                return '🟠', f'No compila; {name} sigue como estaba. {str(exc)[-200:]}', {}
            try:
                self.git(spec, up, timeout=900)
                reasons = working()
            except errors as exc:
                reasons = [str(exc)[-200:]]
            if not reasons:
                unchecked = ' La dirección de comprobación ya no respondía antes: no se ha ' \
                            'comprobado la web.' if spec.get('url') and not web else ''
                return '🟢', f'Desplegado y en marcha.{unchecked}{saved}{self.undo_line(now)}', {}
            # Se vuelve al código anterior; restaurar el CT perdería lo guardado desde entonces.
            op.step('vuelta atrás')
            try:
                self.git(spec, f'git reset --hard {have}')
                if images:      # las de antes, tal cual: reconstruir usaría la base nueva
                    for image, tag in images:
                        self.git(spec, f'docker tag {image} {tag}')
                else:
                    self.git(spec, f'docker compose build {service}', timeout=3600)
                self.git(spec, up, timeout=900)
                missing = working()
            except errors as exc:
                missing = [str(exc)[-200:]]
            if missing:
                return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.{saved}", \
                    self.kept(snapshot, recuperacion='no ha funcionado')
            return '🟠', f"Ha vuelto la versión anterior: {'; '.join(reasons)}. Snapshot " \
                         f'guardado: {snapshot}.{saved}', \
                self.kept(snapshot, recuperacion='versión anterior, comprobada')

    def forward(self, ct, now, name, key):
        """Envía un fichero de sucesos si es nuevo. Devuelve lo enviado."""
        try:
            events = json.loads(self.node.run(ct, 'cat', '/var/lib/agente/' + name))
            made = max(event['hora'] for event in events)
        except (RuntimeError, ValueError, KeyError, TypeError):
            return []                   # aún no ha hecho nada
        if made <= self.state.get(key, 0):
            return []
        start = int(now) * 10 ** 9 + (1000 if key == 'proposed' else 0)
        self.push(events, start)
        self.state[key] = made          # solo si llegó: si falla, se reintenta
        self.save()
        return events

    # --- Pulsaciones --------------------------------------------------------

    def poll(self, now, wait=50):
        updates = self.post('getUpdates', {'offset': self.state.get('offset', 0), 'timeout': wait,
                                           'allowed_updates': ['callback_query']})
        for update in updates:
            # Se guarda antes de actuar: un reinicio no repite la orden.
            self.state['offset'] = update['update_id'] + 1
            self.save()
            if 'callback_query' in update:
                self.pressed(update['callback_query'], now)
        return len(updates)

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
        if action in ('r', 'R'):
            return self.reviewed(ident, where, sure=action == 'R')
        if not offer or now - offer['made'] > (PLANNED if 'at' in offer else VALID):
            self.edit(where, 'Este botón ya no vale. Si sigue pendiente, se volverá a avisar.')
            return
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
        if offer['kind'] == 'desplegar':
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
        else:
            text = 'Se hace un snapshot antes y puede reiniciar el equipo.'
            if market(offer['target']):
                text += ' Comprueba que el mercado esté cerrado.'
        if offer['kind'] != 'arreglo':
            project = offer['kind'] in ('desplegar', 'reconstruir', 'imagen')
            note = self.database_note(self.offer_ct(offer))
            if project and note.startswith('Tiene'):
                note += ' Si hay que deshacer, la base no se restaura sola.'
            text += '\n' + html.escape(note)
        return text

    def execute(self, offer, now):
        try:
            cts = dict(self.machines())
            if offer['kind'] in ('desplegar', 'reconstruir') and offer['target'] in DEPLOY \
                    and DEPLOY[offer['target']]['ct'] in cts:
                self.deploy(offer, now)
            elif offer['kind'] == 'parches' and offer['target'] in cts:
                self.patch(offer['target'], cts[offer['target']])
            elif offer['kind'] == 'app' and offer['target'] in APPS \
                    and APPS[offer['target']]['ct'] in cts:
                self.update(offer['target'], now)
            elif offer['kind'] == 'arreglo' and DEPLOY.get(offer['target'], {}).get('repo'):
                self.remedy(offer['target'], offer.get('diagnostico', ''))
            elif offer['kind'] == 'imagen' and offer['target'].partition('|')[0] in DEPLOY \
                    and DEPLOY[offer['target'].partition('|')[0]]['ct'] in cts:
                self.refresh(offer['target'].partition('|')[0], now,
                             offer['target'].partition('|')[2])
            else:
                self.notify('No se ha hecho nada: ese equipo no está disponible.')
        except politicas.Refused as no:
            if self.order['who'] == 'programada':
                raise                   # se intentará más tarde
            self.notify(f'🟠 <b>No se ha tocado</b>\n{html.escape(no.text)}')
        except politicas.ERRORS as exc:
            self.notify('🔴 <b>Ha fallado</b>\n' + html.escape(str(exc)[-300:])
                        + '\nRevisa el equipo.')

    def remedy(self, project, diagnosis):
        self.notify(*self.remedy_result(project, diagnosis))

    def remedy_result(self, project, diagnosis):
        """El agente prepara el arreglo y abre un PR: no se integra ni se despliega nada."""
        agents = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        if agents is None:
            raise RuntimeError('No encuentro el equipo de agentes.')
        out = self.node.run(agents, 'python3', '/opt/agente/propuesta.py', 'arreglar',
                            DEPLOY[project]['repo'], input=diagnosis, timeout=900)
        try:
            event = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise RuntimeError('El agente no contestó bien: ' + out.strip()[-200:]) from exc
        link = event.get('url', '')
        button = {'inline_keyboard': [[{'text': 'Ver el PR', 'url': link}]]}
        if event.get('estado') == 'pr' and event.get('borrador'):
            return (f'🟡 <b>Arreglo en borrador, sin comprobar · {html.escape(project)}</b>\n'
                    'No había herramientas para probarlo: revísalo con cuidado. No se integra solo.',
                    button)
        if event.get('estado') == 'pr':
            return (f'🟢 <b>Arreglo propuesto · {html.escape(project)}</b>\n'
                    'Revisa el PR; no se integra solo.', button)
        if event.get('estado') == 'pendiente':
            return (f'🟡 <b>Ya hay una propuesta esperándote · {html.escape(project)}</b>\n'
                    'Revísala antes de pedir otra.', button)
        return (f'🔴 <b>Sin arreglo · {html.escape(project)}</b>\n'
                + html.escape(event.get('motivo') or 'La IA no ha propuesto ningún cambio.'), None)

    def patch(self, ct, machine):
        with self.lock():
            done = self.central.patch(self.node, ct, policy=self.policy, **self.facts())
            status = self.node.patch_status(ct) or {}
            state = status.get('estado', '') if done else \
                'No había nada que instalar, o esos mismos parches ya fallaron antes.'
            dot = '🟢' if state.startswith('Actualizado') else '🔴' if state.startswith('REVISAR') else '🟠'
            listed = '\n'.join(status.get('detalle', [])[:12]) if dot == '🟢' else ''
            self.record(f'Parches · {machine}', dot == '🟢', state, time.time())
            if dot == '🔴':
                self.said.append(dot)
                self.deliver()
            else:
                self.notify(f'{dot} <b>Parches · {html.escape(machine)}</b>\n{html.escape(state)}'
                            + (f'\n<blockquote>{html.escape(listed)}</blockquote>' if listed else ''))
            if done and ct != self.central.MONITOR:     # Monitoring no lleva agente que lo cuente
                self.central.analyze(self.node, ct)     # después de avisar, por si falla

    def active(self, spec):
        stopped = []
        for service in spec['services']:
            state = self.node.run(spec['ct'], 'sh', '-c', f'systemctl is-active {service} || true')
            if state.strip() != 'active':
                stopped.append(f'el servicio {service} no está activo')
        return stopped

    def refresh(self, name, now, image=''):
        """Baja la imagen nueva de un servicio de terceros. Si no arranca, vuelve la anterior."""
        spec = DEPLOY[name]
        dot, text = self.change(spec['ct'], 'imagen', f'{name}: imagen nueva {image}'.strip(),
                                lambda op: self.refreshing(op, spec, name, now, image))
        done = ' actualizada' if dot == '🟢' else ''
        self.tell(dot, f'{html.escape(short(name))}: imagen{done}', text, f'{name} · imagen', now)

    def refreshing(self, op, spec, name, now, image):
        errors, ct = (RuntimeError, OSError, subprocess.TimeoutExpired), spec['ct']
        copies, tables = self.copied(spec)
        saved = self.copy_line(copies, now)
        web = bool(spec.get('url')) and not self.pages(spec)
        before, snapshot = self.secured(op, ct, now, copies)

        def working():
            return self.started(spec) or self.lost(spec, tables) or (self.pages(spec, 3) if web else []) \
                or self.settled(ct, before)

        with self.boost(ct, name, op):
            command = ("docker inspect --format '{{.Image}} {{.Config.Image}}' "
                       '$(docker compose ps -q)')
            old = sorted({tuple(line.split()) for line in self.git(spec, command).split('\n')
                          if len(line.split()) == 2})
            try:
                self.git(spec, 'docker compose pull', timeout=3600)
                self.git(spec, 'docker compose up -d', timeout=900)
                reasons = working()
            except errors as exc:
                reasons = [str(exc)[-200:]]
            if not reasons:
                what = f'{image}, en marcha y comprobada.' if image else 'En marcha y comprobada.'
                return '🟢', f'{what}{saved}{self.undo_line(now)}', {}
            op.step('vuelta atrás')
            try:                # las de antes, tal cual; la base de datos no retrocede
                for previous, tag in old:
                    self.git(spec, f'docker tag {previous} {tag}')
                self.git(spec, 'docker compose up -d', timeout=900)
                missing = working()
            except errors as exc:
                missing = [str(exc)[-200:]]
            if missing:
                return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.{saved}", \
                    self.kept(snapshot, recuperacion='no ha funcionado')
            return '🟠', f"Ha vuelto la imagen anterior: {'; '.join(reasons)}. Snapshot " \
                         f'guardado: {snapshot}.{saved}', \
                self.kept(snapshot, recuperacion='imagen anterior, comprobada')

    def within_node(self, wanted, now):
        """Lo pedido, sin pasarse de lo que el nodo tiene: ni más núcleos, ni la RAM que no sobra."""
        wanted = dict(wanted)
        try:
            if 'cores' in wanted:
                wanted['cores'] = min(wanted['cores'], int(self.node.host('nproc').strip()))
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired, AttributeError):
            pass                    # sin saber cuántos hay, se pide lo configurado
        if 'memory' in wanted:
            try:
                free = int(self.node.host('awk', '/MemAvailable/ {print int($2/1024)}',
                                          '/proc/meminfo').strip())
                missing = wanted['memory'] - int(now.get('memory', 0))
                if missing > free - 1024:       # un GB de margen para el nodo
                    del wanted['memory']
            except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired, AttributeError):
                del wanted['memory']            # sin saber qué sobra, no se arriesga
        return wanted

    @contextlib.contextmanager
    def boost(self, ct, name, op):
        """Más máquina mientras dura el cambio; después, lo que había, pase lo que pase."""
        back = []
        try:
            raised, back = self.resources(ct, name)
            if back:
                op.step('recursos', recursos=back)      # si se corta, se sabe con qué se deja
            if raised:
                self.node.pct('set', str(ct), *raised)
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f'recursos del CT {ct}: {exc}', file=sys.stderr, flush=True)
        try:
            yield
        finally:
            if back:
                try:
                    recuperacion.give_back(self.node, ct, back, self.sleep)
                except (RuntimeError, subprocess.TimeoutExpired):
                    self.outbox.put(f'🟠 <b>CT {ct}</b>\nNo se han podido devolver los recursos: '
                                    f'{" ".join(back)}. Ponlos a mano.')

    def resources(self, ct, name):
        """Lo que hay que cambiar para actualizar y con qué se deja como estaba."""
        wanted = CFG['apps_recursos'].get(name)
        if wanted is None:           # sin cifras propias: el perfil general
            wanted = CFG.get('recursos_actualizar') or {}
        normal = wanted.get('normal') or {}
        wanted = wanted.get('actualizar', {} if normal else wanted)
        now = dict(re.findall(r'^(cores|memory|swap): *(\d+)', self.node.pct('config', str(ct)), re.M))
        wanted = self.within_node(wanted, now)
        raised, back = [], []
        for key in ('cores', 'memory', 'swap'):
            # Sin la línea «cores» el CT ya usa todos los núcleos.
            current = now.get(key, '512' if key == 'swap' else None)
            during = current
            if key in wanted and current is not None and int(current) < wanted[key]:
                raised += ['--' + key, str(wanted[key])]
                during = str(wanted[key])
                back += [] if key in normal else ['--' + key, current]
            if key in normal and str(normal[key]) != during:
                back += ['--' + key, str(normal[key])]
        return raised, back

    def update(self, name, now):
        spec = APPS[name]
        dot, text = self.change(spec['ct'], 'app', f"{spec['title']}: versión nueva",
                                lambda op: self.updating(op, spec, name, now))
        self.tell(dot, spec['title'], text, spec['title'], now)

    def updating(self, op, spec, name, now):
        errors, ct = (RuntimeError, OSError, subprocess.TimeoutExpired), spec['ct']
        copies, _ = self.copied(spec, projects=False)
        old = self.installed(name)
        before, snapshot = self.secured(op, ct, now, copies)
        try:
            with self.boost(ct, name, op):
                self.node.run(ct, 'sh', '-c', spec['update'], timeout=3 * 3600)
                self.sleep(60)      # que vuelvan a arrancar
                reasons = self.settled(ct, before, lambda: self.active(spec))
                new = self.installed(name)
                if not new or not newer(new, old or '0'):
                    reasons.append(f'la versión sigue en {old}')
        except errors as exc:
            reasons = [str(exc)[-200:]]
        if not reasons:
            return '🟢', f'Actualizado de {old} a {new}.{self.copy_line(copies, now)}{self.undo_line(now)}', \
                dict(versiones=[f'{old} → {new}'])
        op.step('vuelta atrás')
        try:
            self.node.rollback(ct, snapshot)
            self.sleep(60)
            missing = self.settled(ct, before)
        except errors as exc:
            missing = [str(exc)[-200:]]
        if missing:
            return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.", \
                self.kept(snapshot, recuperacion='no ha funcionado')
        # El snapshot sobra, pero no se borra ahora: caduca solo, y así un corte no lo deja a medias.
        return '🟠', 'Deshecho, todo como antes: ' + '; '.join(reasons), \
            dict(recuperacion='vuelta al snapshot, comprobado')

    # --- El bucle ---------------------------------------------------------------

    def attempt(self, task, now):
        """Que falle una tarea no deja sin botones ni sin avisos al resto."""
        try:
            task(now)
            return True
        except Exception as exc:
            print(f'{task.__name__}:', type(exc).__name__, getattr(exc, 'code', ''), str(exc)[-200:],
                  file=sys.stderr, flush=True)
            return False

    def turn(self, now):
        self.attempt(self.recover, now)
        self.attempt(self.deliver, now)
        if now - self.relayed >= RELAY_EVERY:
            self.relayed = now
            for task in (self.relay, self.projects, self.closing):
                self.attempt(task, now)
        # Sin Telegram no se buscan novedades: probarlas en un clon para no poder contarlas sobra.
        if now - self.state.get('scanned', 0) >= SCAN_EVERY and self.attempt(self.drain, now):
            done = [self.attempt(task, now) for task in (
                self.scan, self.new_images, self.new_rebuilds, self.new_fixes, self.new_exploited,
                self.new_copy_failures)]
            self.state['scanned'] = now if all(done) else now - SCAN_EVERY + 3600     # otra vez en una hora
        self.attempt(self.diagnose, now)
        self.attempt(self.run_due, self.clock())
        if not self.attempt(self.poll, self.clock()):
            self.sleep(20)


# --- Tarjetas gráficas ----------------------------------------------------

MARKS = {'🟢': 'good', '✅': 'good', '🟠': 'warn', '🟡': 'warn', '⚠': 'warn', '🔴': 'bad', '❌': 'bad',
         '⏳': 'info'}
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
        photos = state.setdefault('photos', [])
        editing = method == 'editMessageText' and body.get('message_id') in photos
        fresh = method == 'sendMessage' and (mode == 'grafico'
                                             or mode == 'auto' and body['text'].startswith('🔴'))
        if not (editing or fresh):
            return post(method, body)
        text = body['text']
        keep = {key: body[key] for key in ('chat_id', 'message_id', 'reply_markup') if key in body}
        try:
            picture = {'photo': render(picture_of(text))}
            if fresh:
                sent = post('sendPhoto', dict(keep, caption=short_caption(text), parse_mode='HTML'), picture)
                if isinstance(sent, dict):
                    photos.append(sent.get('message_id'))
                    del photos[:-300]
                    save()
                return sent
            media = dict(type='photo', media='attach://photo', caption=short_caption(text), parse_mode='HTML')
            return post('editMessageMedia', dict(keep, media=media), picture)
        except Exception as exc:        # la tarjeta es un adorno: el mensaje sale igual
            print('Tarjeta gráfica:', type(exc).__name__, getattr(exc, 'code', ''), file=sys.stderr, flush=True)
        if editing:
            return post('editMessageCaption', dict(keep, caption=text[:1024] if len(text) <= 1024
                                                   else short_caption(text), parse_mode='HTML'))
        return post(method, body)
    return send


# --- Instalación y servicio ---------------------------------------------

def load_alerts():
    """telegram-elite.py, para subir imágenes igual que él."""
    spec = importlib.util.spec_from_file_location('avisos', Path(__file__).resolve().parent / 'telegram-elite.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_central():
    here = Path(__file__).resolve().parent
    path = next((p for p in (here / 'analisis-central.py', here / 'inventory/analisis-central.py')
                 if p.is_file()), None)
    if not path:
        raise SystemExit('Falta analisis-central.py junto a este script.')
    spec = importlib.util.spec_from_file_location('central', path)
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


def write_private(path, data):
    historial.write_atomic(path, json.dumps(data, ensure_ascii=False))


def read_state(path):
    """Lo que el bot recordaba. Si el fichero está dañado se aparta y se empieza de cero: lo
    pendiente se vuelve a ofrecer, y los bloqueos van en otro sitio."""
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
        if isinstance(state, dict):
            return state
    except FileNotFoundError:
        return {}
    except (ValueError, OSError):
        pass
    path.replace(path.with_name('estado.roto.json'))
    historial.Outbox().put('🟠 <b>El bot ha perdido su memoria</b>\nSu fichero de estado estaba dañado y se '
                           'ha apartado. Volverán a llegar los avisos de lo pendiente.')
    return {}


def unit(script):
    return ('[Unit]\nDescription=Actualizar desde Telegram\nAfter=network-online.target\n'
            f'Wants=network-online.target\n\n[Service]\nExecStart=/usr/bin/python3 {script} servicio\n'
            'Restart=always\nRestartSec=30\n\n[Install]\nWantedBy=multi-user.target\n')


def github_api(token):
    def call(method, path, body=None):
        request = urllib.request.Request(
            'https://api.github.com' + path, None if body is None else json.dumps(body).encode(),
            {'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
             'User-Agent': 'monitoring'}, method=method)
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    return call


def share_token(node, token):
    """El CT de agentes usa el mismo: por la entrada, sin pasar por la línea de órdenes."""
    ct = next((ct for ct, name in node.eligible() if name == AGENTS), None)
    if ct is None:
        return False
    node.run(ct, 'sh', '-c', 'cat > /etc/agente/token && cat /etc/agente/token '
                             '> /etc/agente/escritura', input=token)
    return True


def add_github():
    if not CONFIG.exists():
        raise SystemExit('Primero: aprobaciones.py instalar')
    print('Token de GitHub de tus repositorios, con «Contents» y «Pull requests» de escritura.\n'
          'Sirve el mismo que usa el agente.')
    token = getpass.getpass('Token (no se muestra) > ').strip()
    call = github_api(token)
    for name, spec in DEPLOY.items():
        try:
            call('GET', f"/repos/{spec['repo']}/pulls?per_page=1")
            print(f'{name}: acceso correcto')
        except OSError as exc:
            raise SystemExit(f'{name}: GitHub responde {exc}. No se modifica nada.') from None
    write_private(CONFIG, dict(json.loads(CONFIG.read_text(encoding='utf-8')), github=token))
    shared = share_token(load_central().Node(), token)
    print('El agente usa ahora el mismo token.' if shared
          else 'AVISO: no encuentro el CT de agentes; su token no se ha cambiado.')
    subprocess.run(['systemctl', 'restart', 'aprobaciones.service'], check=True)
    print('Guardado. Las propuestas llegarán con el botón «Integrar y desplegar».')


def install():
    print('Vale el bot de los avisos: su token está en @BotFather, /mybots, API Token.\n'
          'Antes de seguir, abre su chat y escribe /start.')
    token = getpass.getpass('Token del bot (no se muestra) > ').strip()
    if not re.fullmatch(r'\d+:[\w-]+', token):
        raise SystemExit('Token con formato incorrecto. No se modifica nada.')
    post = bot(token)
    try:
        print('Bot verificado: @' + post('getMe', {})['username'])
        for row in post('getUpdates', {'limit': 30}):
            sender = row.get('message', {}).get('from', {})
            if sender:
                print('  Usuario encontrado:', sender['id'], sender.get('first_name', ''))
    except OSError:
        raise SystemExit('Telegram no respondió. Comprueba el token y la conexión.') from None
    user = input('Tu ID numérico (el único que podrá pulsar) > ').strip()
    if not user.isdigit():
        raise SystemExit('ID incorrecto. No se modifica nada.')
    load_central()
    kept = json.loads(CONFIG.read_text(encoding='utf-8')) if CONFIG.exists() else {}
    write_private(CONFIG, dict(kept, token=token, user=int(user)))
    UNIT.write_text(unit(Path(__file__).resolve().as_posix()), encoding='utf-8')
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'enable', 'aprobaciones.service'], check=True)
    # «restart» y no «--now»: al reinstalar hay que leer la configuración nueva.
    subprocess.run(['systemctl', 'restart', 'aprobaciones.service'], check=True)
    print('Instalado. En unos minutos llegará lo pendiente, con sus botones.')


def revert():
    subprocess.run(['systemctl', 'disable', '--now', 'aprobaciones.service'], check=False)
    for path in (UNIT, CONFIG, STATE):
        path.unlink(missing_ok=True)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    print('Desinstalado.')


def report():
    """Solo lee: ni instala, ni refresca listas, ni envía nada."""
    central = load_central()
    node = central.Node()
    service = Service(central, node, None, 0, {})
    cts = dict(node.eligible())
    for ct, machine in cts.items():
        try:
            count = len(central.security_updates(node.simulation(ct)))
            print(f'CT {ct} · {machine}: {count} parches de seguridad pendientes')
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f'CT {ct} · {machine}: ERROR {exc}')
    for name, spec in APPS.items():
        have = published = None
        with contextlib.suppress(RuntimeError, subprocess.TimeoutExpired):
            have = service.installed(name) if spec['ct'] in cts else None
        with contextlib.suppress(OSError, ValueError, KeyError):
            published = github(name)
        print(f"{spec['title']}: instalada {have or 'NO SE PUEDE LEER'}, "
              f"publicada {published or 'sin respuesta de GitHub'}")


def serve():
    config = json.loads(CONFIG.read_text(encoding='utf-8'))
    central = load_central()
    STATE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    state = read_state(STATE)
    import sandbox
    node = central.Node()
    post = illustrated(bot(config['token']), render_in_monitoring, state,
                       lambda: write_private(STATE, state), CFG.get('telegram_modo', 'grafico'))
    service = Service(central, node, post, config['user'], state,
                      box=sandbox.Sandbox(node, central.worse) if sandbox.enabled(CFG) else None,
                      save=lambda: write_private(STATE, state),
                      hub=github_api(config['github']) if config.get('github') else None,
                      token=config.get('github', ''))
    while True:
        service.turn(time.time())


def rules():
    central = load_central()
    return central.rules(central.Node())


def history(ct):
    print('\n'.join(rules().journal.lines(int(ct) if ct else None)) or 'No hay nada apuntado.')


def unblock(ct):
    """Lo mismo que el botón «Ya lo he revisado»."""
    policy = rules()
    found = policy.stored()
    wanted = list(found) if ct == 'todo' else [ct] if ct in found else []
    if not wanted:
        raise SystemExit('Bloqueados: ' + (', '.join(found) or 'ninguno')
                         + '. Uso: aprobaciones.py desbloquear CT | todo')
    for one in wanted:
        lock = policy.unblock(one, 'consola')
        print(f"CT {one}: desbloqueado ({lock.get('motivo', '')})")


def busy():
    """¿Se está cambiando algo ahora? Termina con 3 si es así: no es momento de reiniciar."""
    try:
        with now_or_never():
            print('Libre.')
    except BlockingIOError:
        journal = rules().journal
        pending = journal.open()
        for op in pending:
            print(f"En marcha: CT {op.get('ct')} · {op.get('tipo')}")
        if not journal.path.exists():       # lo lleva una versión anterior, que no apuntaba nada
            print('El nodo está trabajando.')
        if pending or not journal.path.exists():
            raise SystemExit(3) from None
        print('Solo se está analizando: se puede reiniciar.')


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    actions = {'instalar': install, 'github': add_github, 'estado': report, 'revertir': revert,
               'servicio': serve, 'historial': history, 'desbloquear': unblock, 'ocupado': busy}
    parser.add_argument('accion', choices=actions)
    parser.add_argument('ct', nargs='?', default='')
    args = parser.parse_args()
    actions[args.accion](*([args.ct] if args.accion in ('historial', 'desbloquear') else []))


if __name__ == '__main__':
    main()
