#!/usr/bin/env python3
"""Avisos por Telegram: tarjetas claras y solo de lo grave.

En el nodo Proxmox: python3 /root/telegram-elite.py instalar | actualizar | probar | revertir
El ciclo de cada minuto corre en el contenedor collector del CT de Monitoring.
"""
import argparse
import calendar
import datetime as dt
import getpass
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CT = '110'         # en el nodo manda la configuración
BASE = Path('/opt/monitor-compose')
FOLDER = BASE / 'avisos-elite'
SCRIPT = FOLDER / 'telegram_elite.py'
CONFIG = BASE / 'runtime/collector/telegram.json'
UNITS = Path('/etc/systemd/system')
INSIDE_CONFIG = Path('/etc/infra/telegram.json')
STATE = Path('/var/lib/infra/avisos/state.json')
PROMETHEUS = 'http://prometheus:9090/api/v1/'
LOKI = 'http://loki:3100/loki/api/v1/'
GRAFANA = ''      # se rellena al copiar el script al CT
QUIET_CYCLES = 3
COOLDOWN = 4 * 3600          # un suceso no se repite antes
MONITORING = ''   # IP de Monitoring: sus propias comprobaciones no son un ataque
OWN = ()          # tus IP públicas (ips_propias): entrar tú mal no es un ataque
ATTACK = 50                  # bloqueos de un dominio en 10 minutos
ATTACK_COOLDOWN = 24 * 3600  # Cloudflare ya lo para: basta una vez al día
SECRETS = r'(?i).*(\.env|\.git|\.aws|\.ssh|wp-login|wp-admin|xmlrpc|phpmyadmin|\.sql|backup).*'

CRITICAL = ('🔴', 'CRÍTICO')
WARNING = ('🟠', 'ATENCIÓN')

# Alerta: (nivel, título, etiqueta con el detalle, estado, siguiente paso)
RULES = {
    'ServicioInaccesible': (CRITICAL, 'Web caída', 'ruta', 'Sin respuesta',
                            'Comprobar que el destino está encendido.'),
    'AgenteSinDatos': (CRITICAL, 'Equipo sin datos', None, 'El agente no informa',
                       'Comprobar que el equipo está encendido y el servicio del agente.'),
    'ServicioFallido': (CRITICAL, 'Servicio en fallo', 'servicio', 'En fallo',
                        'Revisar el servicio con systemctl status.'),
    'ContenedorDetenido': (CRITICAL, 'Contenedor detenido', 'contenedor', 'Detenido',
                           'Revisar sus registros con docker logs.'),
    'DockerNoSaludable': (CRITICAL, 'Contenedor no saludable', 'contenedor', 'No saludable',
                          'Revisar sus registros con docker logs.'),
    'RecursosElevados': (WARNING, 'Recursos al límite', None, 'Disco o RAM al {value} %',
                         'Liberar espacio o ampliar el equipo.'),
    'CertificadoProximoACaducar': (WARNING, 'Certificado a punto de caducar', None,
                                   'Caduca en menos de 15 días', 'Renovarlo en Nginx Proxy Manager.'),
}


# --- Qué está pasando -----------------------------------------------------

def parse_time(text):
    return calendar.timegm(time.strptime(text[:19], '%Y-%m-%dT%H:%M:%S'))


def local(stamp):
    """Hora de España (CET/CEST) sin depender de la base de zonas del contenedor."""
    moment = dt.datetime.fromtimestamp(stamp, dt.timezone.utc)

    def last_sunday(month):
        day = dt.datetime(moment.year, month, 31, 1, tzinfo=dt.timezone.utc)
        return day - dt.timedelta(days=(day.weekday() + 1) % 7)

    summer = last_sunday(3) <= moment < last_sunday(10)
    return moment + dt.timedelta(hours=2 if summer else 1)


def clock(stamp):
    return local(stamp).strftime('%H:%M')


def span(seconds):
    minutes = max(0, int(seconds // 60))
    if minutes < 60:
        return f'{minutes} min'
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f'{hours} h {minutes} min'
    return f'{hours // 24} días'


def problem(kind, subject, detail, state, since, level, title, advice, board, web=''):
    return dict(kind=kind, subject=subject, detail=detail, state=state, since=since,
                level=list(level), title=title, advice=advice, board=board, web=web)


def current(alerts, patches, names, now, gateways=()):
    found = {}
    for row in gateways:
        name = row.get('nombre', '-')
        found['Salida|' + name] = problem('Salida', name, '', 'Sin conexión', now, CRITICAL,
                                          'Salida a Internet caída',
                                          'Revisar el router o la línea en OPNsense.',
                                          'infra-inicio')
    for item in alerts:
        labels = item['labels']
        rule = RULES.get(labels.get('alertname'))
        if not rule or item.get('state') != 'firing':
            continue
        level, title, detail_label, state, advice = rule
        web = labels.get('web', '')
        machine = labels.get('equipo') or labels.get('instance', '-')
        subject = web or names.get(machine, machine)
        detail = labels.get(detail_label, '') if detail_label else ''
        if '{value}' in state:
            state = state.format(value=round(float(item.get('value', 0))))
        # Las rutas de una misma web se juntan; servicios y contenedores van por separado.
        key = '|'.join((labels['alertname'], subject, '' if web else detail))
        since = parse_time(item['activeAt']) if item.get('activeAt') else now
        board = 'infra-inicio' if web else 'infra-servicios'
        if key in found:
            known = found[key]
            known['detail'] = ', '.join(sorted(set(known['detail'].split(', ')) | {detail}))
            known['since'] = min(known['since'], since)
        else:
            found[key] = problem(labels['alertname'], subject, detail, state, since, level,
                                 title, advice, board, web)
    for row in patches:
        result = row.get('dependencia', '')
        if result.startswith('REVISAR'):
            level, title = CRITICAL, 'Parche para revisar a mano'
            advice = 'Entrar en el equipo. El snapshot se conserva.'
        elif result.startswith(('Deshecho', 'Sin espacio')):
            level, title = WARNING, 'Parche no aplicado'
            advice = 'Ver el motivo en el panel de seguridad.'
        else:
            continue
        machine = row.get('equipo', '-')
        key = '|'.join(('Parche', machine, row.get('declarada', ''), result))
        found[key] = problem('Parche', names.get(machine, machine), '', result, now, level,
                             title, advice, 'infra-seguridad')
    return found


# --- Sucesos: webs y Cloudflare -------------------------------------------

INCIDENTS = {  # lo que ya detecta el colector de seguridad (guard.py)
    'Pico de tráfico': ('Muchas peticiones', '{n} en 1 min', 'infra-npm',
                        'Mirar si es tráfico esperado.'),
    'Errores 5xx': ('Errores del servidor', '{n} errores 5xx en 1 min', 'infra-npm',
                    'Revisar la aplicación que hay detrás.'),
    'Accesos denegados': ('Contraseñas probadas', '{n} rechazos en 5 min en {web}', 'infra-npm',
                          'Si no eres tú, bloquear la IP en Cloudflare.'),
    'Varios dominios': ('Contraseñas probadas', '{n} rechazos en 5 min en {web}', 'infra-npm',
                        'Si no eres tú, bloquear la IP en Cloudflare.'),
}


def mine():
    """Filtro de Loki que deja fuera tus propias IP."""
    return ' | ip!~`' + '|'.join(re.escape(ip) for ip in OWN) + '`' if OWN else ''


def event(key, subject, state, level, title, advice, board, now, detail=''):
    web = subject if re.fullmatch(r'[\w-]+(\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}', subject) else ''
    return key, problem('Suceso', subject, detail, state, now, level, title, advice, board, web)


def events(ask, now, live=()):
    """Cada consulta a Loki devuelve filas (etiquetas, valor).

    `live`: webs que han contestado en las últimas 24 h; sin la lista se avisa de todas.
    """
    found = []
    for labels, _ in ask('sum by(tipo,web,ip,cantidad)(count_over_time({job="infra_incident"} '
                         '| json | estado="Nueva" [5m]))'):
        rule = INCIDENTS.get(labels.get('tipo'))
        if not rule or labels.get('ip') == MONITORING or labels.get('ip') in OWN:
            continue
        title, state, board, advice = rule
        subject = labels.get('ip') or labels.get('web', '-')
        state = state.format(n=labels.get('cantidad', '?'), web=labels.get('web', '-'))
        found.append(event(f'{title}|{subject}', subject, state, WARNING, title, advice, board, now))
    for labels, value in ask('sum by(web)(count_over_time({job="infra_waf"} | json web="web" '
                             f'[10m])) >= {ATTACK}'):
        web = labels.get('web', '-')
        if live and web not in live:
            continue
        found.append(event('Ataque|' + web, web, f'{round(value)} bloqueos en 10 min', WARNING,
                           'Ataque en Cloudflare', 'Cloudflare lo está parando; mirar quién es.',
                           'infra-cloudflare', now))
    for labels, _ in ask('sum by(web,ip,ruta,estado)(count_over_time({job="npm"} | json web="web",'
                         'ip="ip",ruta="ruta",estado="estado" | ruta=~`' + SECRETS + '` '
                         f'| estado=~"2.." | ip!="{MONITORING}"{mine()} [5m]))'):
        web = labels.get('web', '-')
        found.append(event(f"Secreto|{web}|{labels.get('ruta')}", web,
                           f"Respuesta {labels.get('estado')} a {labels.get('ip', '-')}", CRITICAL,
                           'Secretos respondidos',
                           'Abrir la ruta: si enseña datos, cambiar las claves.',
                           'infra-cloudflare', now, labels.get('ruta', '')))
    working = ask('sum(count_over_time({job="infra_guard"} | json cloudflare="cloudflare" '
                  '| cloudflare="OK" [20m]))')
    if not working or not working[0][1]:
        found.append(event('Recogida|Cloudflare', 'Cloudflare', 'Sin datos desde hace 20 min',
                           WARNING, 'Cloudflare sin recogida',
                           'Revisar infra-guard.service en el CT de Monitoring.', 'infra-cloudflare', now))
    return dict(found)


def summary(prometheus, loki, patches, names, opened, now):
    """La tarjeta de las 09:00."""
    webs = prometheus('min by(web) (probe_success)')
    down = sorted(labels.get('web', '-') for labels, value in webs if not value)
    blocks = sorted(loki('sum by(web)(count_over_time({job="infra_waf"} | json web="web" [24h]))'),
                    key=lambda row: -row[1])
    pending = [f"{names.get(labels.get('equipo'), labels.get('equipo', '-'))} ({round(value)})"
               for labels, value in prometheus('infra_seguridad > 0')]
    recent = {local(now - age).strftime('%Y-%m-%d') for age in (0, 86400)}
    patched = [f"• {names.get(row.get('equipo'), row.get('equipo', '-'))} — {row.get('dependencia')}"
               for row in patches if str(row.get('declarada', ''))[:10] in recent]
    esc = html.escape
    parts = [
        f'🌐 <b>Webs:</b> {len(webs) - len(down)} de {len(webs)}'
        + (esc(' · caídas: ' + ', '.join(down)) if down else ''),
        f'🚨 <b>Incidencias abiertas:</b> {len(opened)}',
        f'🛡 <b>Bloqueos 24 h:</b> {round(sum(v for _, v in blocks))}'
        + (f"\n      el que más: {esc(blocks[0][0].get('web', '-'))}" if blocks else ''),
        '🔧 <b>Parches de ayer y hoy</b>\n'
        + (f"<blockquote>{esc(chr(10).join(patched))}</blockquote>" if patched else 'ninguno'),
        f"🔒 <b>Seguridad pendiente:</b> {esc(', '.join(pending) or 'nada')}"]
    return {'text': '📋 <b>Resumen diario</b>\n\n' + '\n\n'.join(parts),
            'buttons': [{'text': 'Abrir panel', 'url': f'{GRAFANA}/d/infra-inicio'}]}


# --- La tarjeta -----------------------------------------------------------

def card(items, now, resolved=False):
    """Una tarjeta por sujeto; manda el nivel más grave."""
    worst = min(items, key=lambda i: i['level'] != list(CRITICAL))
    titles = sorted({i['title'] for i in items})
    title = titles[0] if len(titles) == 1 else f'{len(items)} incidencias'
    dot, level = ('🟢', 'RESUELTO') if resolved else worst['level']
    subject = html.escape(worst['subject'])
    rows, advice = [], []
    started = min(i['since'] for i in items)

    def field(label, value):
        rows.append(f'<b>{label}:</b> {html.escape(value)}')

    if len(items) > 1:
        for item in items:
            detail = item['detail'] or ('' if resolved else item['state'])
            rows.append(html.escape(f"• {item['title']}: {detail}".rstrip(': ')))
    elif not resolved:
        field('Estado', worst['state'])
        if worst['detail']:
            field('Ruta' if worst['web'] else 'Elemento', worst['detail'])
    if resolved:
        field('Duración', span(max(i['gone'] for i in items) - started))
    else:
        if worst['kind'] not in ('Parche', 'Suceso'):
            field('Desde', f'{clock(started)} · hace {span(now - started)}')
        advice = sorted({i['advice'] for i in items})
    text = f'{dot} <b>{level} · {title}</b>\n{subject}\n\n<blockquote>{chr(10).join(rows)}</blockquote>'
    if advice:
        text += '\n➜ ' + html.escape(' '.join(advice))
    buttons = [{'text': 'Abrir panel', 'url': f"{GRAFANA}/d/{worst['board']}"}]
    if worst['web']:
        buttons.append({'text': 'Abrir web', 'url': 'https://' + worst['web']})
    return {'text': text, 'buttons': buttons}


# --- Ciclo ----------------------------------------------------------------

def by_subject(items):
    groups = {}
    for item in items:
        groups.setdefault(item['subject'], []).append(item)
    return groups.values()


def flush(queue, send_card):
    del queue[:-50]
    for _ in range(10):
        if not queue:
            break
        try:
            send_card(queue[0])
        except Exception as exc:
            print('Telegram:', type(exc).__name__, getattr(exc, 'code', ''), file=sys.stderr)
            break
        queue.pop(0)


def cycle(state, alerts, patches, names, send_card, now, gateways=(), happened=None, extra=()):
    found = current(alerts, patches, names, now, gateways)
    opened = state.setdefault('open', {})
    queue = state.setdefault('queue', [])
    fresh = []
    for key, item in found.items():
        if key not in opened:
            fresh.append(item)
        else:
            item['since'] = opened[key]['since']
        opened[key] = item
    gone = []
    for key in [k for k in opened if k not in found]:
        item = opened[key]
        item.setdefault('gone', now)
        item['misses'] = item.get('misses', 0) + 1
        if item['misses'] >= QUIET_CYCLES:
            del opened[key]
            if item['kind'] != 'Parche':  # un parche es un suceso: no se «recupera»
                gone.append(item)
    queue += [card(group, now) for group in by_subject(fresh)]
    queue += [card(group, now, resolved=True) for group in by_subject(gone)]
    sent = {k: t for k, t in state.get('events', {}).items()
            if now - t < (ATTACK_COOLDOWN if k.startswith('Ataque|') else COOLDOWN)}
    news = [item for key, item in (happened or {}).items() if key not in sent]
    left = state.setdefault('investigar', [])      # lo recoge aprobaciones.py para la IA
    left += [dict(web=item['web'], hora=int(now)) for key, item in (happened or {}).items()
             if key not in sent and key.startswith('Errores del servidor|') and item.get('web')]
    del left[:-20]
    sent.update({key: now for key in (happened or {}) if key not in sent})
    state['events'] = sent
    queue += [card(group, now) for group in by_subject(news)]
    queue += list(extra)
    flush(queue, send_card)


def save(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(state, ensure_ascii=False), encoding='utf-8')
    temporary.replace(path)


def fetch(url):
    with urllib.request.urlopen(url, timeout=12) as response:
        return json.load(response)['data']


def run(path, get, send_card, now):
    """Si Prometheus falla se lanza la excepción antes de tocar el estado."""
    def rows(base, expr):
        result = get(base + 'query?' + urllib.parse.urlencode({'query': expr}))['result']
        return [(row['metric'], float(row.get('value', (0, 1))[1])) for row in result]

    def query(expr):
        return [metric for metric, _ in rows(PROMETHEUS, expr)]

    def loki(expr):
        return rows(LOKI, expr)

    alerts = get(PROMETHEUS + 'alerts')['alerts']
    patches = query('infra_aplicacion{nombre="Parches"}')
    names = {row['equipo']: row['maquina'] for row in query('last_over_time(infra_ficha[24h])')}
    # Tres minutos seguidos caída: un corte breve no es noticia.
    gateways = query('max_over_time(infra_gateway[3m]) == 0')
    state = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
    # Si Loki no contesta, las alertas de Prometheus siguen saliendo.
    happened, extra = {}, []
    try:
        live = {labels.get('web') for labels, value in rows(
            PROMETHEUS, 'max by(web)(max_over_time(probe_success[24h]))') if value}
        happened = events(loki, now, live)
        today = local(now).strftime('%Y-%m-%d')
        if local(now).hour == 9 and state.get('summary') != today:
            extra.append(summary(lambda expr: rows(PROMETHEUS, expr), loki, patches, names,
                                 state.get('open', {}), now))
            state['summary'] = today
    except Exception as exc:
        print('Loki:', type(exc).__name__, getattr(exc, 'code', ''), file=sys.stderr)
    cycle(state, alerts, patches, names, send_card, now, gateways, happened, extra)
    save(path, state)


# --- Telegram -------------------------------------------------------------

def bot(token):
    def post(method, body):
        request = urllib.request.Request(f'https://api.telegram.org/bot{token}/{method}',
                                         json.dumps(body).encode(),
                                         {'Content-Type': 'application/json'})
        with urllib.request.urlopen(request, timeout=12) as response:
            return json.load(response)['result']
    return post


def send(post, chat, message):
    body = dict(chat_id=chat, text=message['text'], parse_mode='HTML',
                disable_web_page_preview=True)
    buttons = message.get('buttons')
    if not buttons:
        return post('sendMessage', body)
    try:
        return post('sendMessage', dict(body, reply_markup={'inline_keyboard': [buttons]}))
    except urllib.error.HTTPError as exc:
        if exc.code != 400:
            raise
    links = '\n'.join(f"{b['text']}: {html.escape(b['url'])}" for b in buttons)
    return post('sendMessage', dict(body, text=body['text'] + '\n\n' + links))


def examples(now):
    web = dict(labels={'alertname': 'ServicioInaccesible', 'web': 'ejemplo.local', 'ruta': 'NPM'},
               state='firing', activeAt=time.strftime('%Y-%m-%dT%H:%M:%S',
                                                      time.gmtime(now - 360)))
    disk = dict(labels={'alertname': 'RecursosElevados', 'equipo': 'Equipo de ejemplo'},
                state='firing', value='91', activeAt=web['activeAt'])
    items = current([web, disk], [], {}, now).values()
    cards = [card(group, now) for group in by_subject(items)]
    solved = [dict(item, gone=now) for item in items if item['web']]
    return cards + [card(solved, now, resolved=True)]


# --- Instalación ----------------------------------------------------------

def conflicts(base):
    found = []
    alert = base / 'runtime/alerts/alert.yml'
    if alert.is_file() and 'telegram_configs' in alert.read_text(encoding='utf-8'):
        found.append('Alertmanager ya envía a Telegram (monitoring, opción 10).')
    guard = base / 'runtime/collector/guard.json'
    if guard.is_file() and json.loads(guard.read_text(encoding='utf-8')).get('tg'):
        found.append('Seguridad web ya envía a Telegram (monitoring, opción 10, categoría 7).')
    return found


def units():
    command = ('cd /opt/monitor-compose && exec docker compose exec -T collector '
               'python - ciclo <avisos-elite/telegram_elite.py')
    (UNITS / 'infra-avisos.service').write_text(
        '[Unit]\nDescription=Avisos por Telegram\nAfter=docker.service\n'
        '[Service]\nType=oneshot\nWorkingDirectory=/opt/monitor-compose\n'
        f"ExecStart=/bin/bash -ec '{command}'\nTimeoutStartSec=55\n", encoding='utf-8')
    (UNITS / 'infra-avisos.timer').write_text(
        '[Unit]\nDescription=Avisos por Telegram cada minuto\n'
        '[Timer]\nOnCalendar=*-*-* *:*:30\nAccuracySec=1s\n'
        '[Install]\nWantedBy=timers.target\n', encoding='utf-8')


def systemctl(*args):
    subprocess.run(['systemctl', *args], check=True)


def collector(action):
    """Ejecuta este mismo script dentro del contenedor collector."""
    subprocess.run(['docker', 'compose', 'exec', '-T', 'collector', 'python', '-', action],
                   input=SCRIPT.read_text(encoding='utf-8'), text=True, cwd=BASE, check=True)


def inside(action):
    """Acciones que se ejecutan en el CT de Monitoring."""
    if action == 'comprobar':
        for line in conflicts(BASE):
            print(line)
        return 1 if conflicts(BASE) else 0
    if action == 'activar':
        os.chown(CONFIG, 0, 10001)
        os.chmod(CONFIG, 0o640)
        units()
        systemctl('daemon-reload')
        systemctl('enable', '--now', 'infra-avisos.timer')
        print('Avisos activados: se revisa cada minuto.')
    elif action == 'probar':
        collector('ejemplo')
    elif action == 'quitar':
        subprocess.run(['systemctl', 'disable', '--now', 'infra-avisos.timer'], check=False)
        for name in ('infra-avisos.service', 'infra-avisos.timer'):
            (UNITS / name).unlink(missing_ok=True)
        systemctl('daemon-reload')
        CONFIG.unlink(missing_ok=True)
        shutil.rmtree(FOLDER, ignore_errors=True)
        shutil.rmtree(BASE / 'runtime/inventory/avisos', ignore_errors=True)
        print('Avisos desinstalados.')
    return 0


def container(*args, text=None):
    return subprocess.run(['pct', 'exec', CT, '--', *args], input=text, text=True,
                          check=False).returncode


def copy(path, text):
    command = 'mkdir -p "$(dirname "$1")" && umask 077 && cat > "$1"'
    if container('sh', '-c', command, 'sh', path.as_posix(), text=text):
        raise SystemExit(f'No se pudo escribir {path.as_posix()} en el CT {CT}.')


def remote(action):
    return container('python3', SCRIPT.as_posix(), action, '--dentro')


def ask_telegram():
    print('En Telegram: @BotFather, /newbot. Después escribe /start a tu bot nuevo.')
    token = getpass.getpass('Token del bot (no se muestra) > ').strip()
    if not re.fullmatch(r'\d+:[\w-]+', token):
        raise SystemExit('Token con formato incorrecto. No se modifica nada.')
    post = bot(token)
    try:
        print('Bot verificado: @' + post('getMe', {})['username'])
        for row in post('getUpdates', {'limit': 30}):
            chat = row.get('message', {}).get('chat', {})
            if chat.get('type') == 'private':
                print('  Chat encontrado:', chat['id'], chat.get('first_name', ''))
    except OSError:
        raise SystemExit('Telegram no respondió. Comprueba el token y la conexión.') from None
    chat = input('ID numérico de tu chat > ').strip()
    if not re.fullmatch(r'-?\d+', chat):
        raise SystemExit('ID de chat incorrecto. No se modifica nada.')
    return token, chat


def node(action):
    global CT
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ajustes                      # solo en el nodo; dentro del CT no existe
    cfg = ajustes.load()
    CT = str(cfg['monitoring_ct'])
    source = Path(__file__).read_text(encoding='utf-8')
    if action in ('instalar', 'actualizar'):
        if not cfg['monitoring_ip']:
            raise SystemExit('Falta la IP de Monitoring en la configuración de atalaya.')
        source = ajustes.localize(source, GRAFANA=ajustes.grafana(cfg),
                                  MONITORING=cfg['monitoring_ip'],
                                  OWN=tuple(cfg.get('ips_propias', ())))
    if action == 'instalar':
        copy(SCRIPT, source)
        if remote('comprobar'):
            raise SystemExit('Desactiva antes esos envíos para no recibir avisos duplicados.')
        token, chat = ask_telegram()
        copy(CONFIG, json.dumps({'token': token, 'chat': chat}))
        return remote('activar')
    if action == 'actualizar':
        copy(SCRIPT, source)
        print('Script actualizado; el token no cambia. Se aplica en el próximo minuto.')
        return 0
    return remote('probar' if action == 'probar' else 'quitar')


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('accion', choices=('instalar', 'actualizar', 'probar', 'revertir', 'comprobar',
                                           'activar', 'quitar', 'ciclo', 'ejemplo'))
    parser.add_argument('--dentro', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.accion in ('ciclo', 'ejemplo'):
        config = json.loads(INSIDE_CONFIG.read_text(encoding='utf-8'))
        post = bot(config['token'])

        def deliver(message):
            send(post, config['chat'], message)

        if args.accion == 'ciclo':
            run(STATE, fetch, deliver, time.time())
        else:
            for message in examples(time.time()):
                deliver(message)
            print('Enviadas tres tarjetas de ejemplo.')
        return 0
    return inside(args.accion) if args.dentro else node(args.accion)


if __name__ == '__main__':
    sys.exit(main())
