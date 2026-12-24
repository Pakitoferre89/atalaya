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
import importlib.util
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import uuid
import urllib.parse
import urllib.request
from pathlib import Path

CT = '110'         # en el nodo manda la configuración
BASE = Path('/opt/monitor-compose')
FOLDER = BASE / 'avisos-elite'
SCRIPT = FOLDER / 'telegram_elite.py'
CONFIG = BASE / 'runtime/collector/telegram.json'
UNITS = Path('/etc/systemd/system')
DRAWER = FOLDER / 'tarjetas.py'
LIB = Path('/var/lib/infra/avisos/lib')      # Pillow, fuentes y dibujante, dentro del collector
PILLOW = '13.0.0'
MODE = 'grafico'  # grafico | auto (imagen solo en lo crítico y en el resumen) | texto
INSIDE_CONFIG = Path('/etc/infra/telegram.json')
STATE = Path('/var/lib/infra/avisos/state.json')
PROMETHEUS = 'http://prometheus:9090/api/v1/'
LOKI = 'http://loki:3100/loki/api/v1/'
GRAFANA = ''      # se rellena al copiar el script al CT
QUIET_CYCLES = 3
COOLDOWN = 4 * 3600          # un suceso no se repite antes
MONITORING = ''   # IP de Monitoring: sus propias comprobaciones no son un ataque
OWN = ()          # tus IP públicas (ips_propias): entrar tú mal no es un ataque
COUNTRIES = {}  # código y nombre de cada país; se rellena al copiar el script al CT
NOT_YOURS = ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3')
IP_EVERY = 600               # cada cuánto se pregunta la IP pública
ATTACK = 50                  # bloqueos de un dominio en 10 minutos
ATTACK_COOLDOWN = 24 * 3600  # Cloudflare ya lo para: basta una vez al día
SECRETS = r'(?i).*(\.env|\.git|\.aws|\.ssh|wp-login|wp-admin|xmlrpc|phpmyadmin|\.sql|backup).*'

CRITICAL = ('🔴', 'CRÍTICO')
WARNING = ('🟠', 'ATENCIÓN')

# Lo que prueba el colector cuando no hay OPNsense, de la causa a la consecuencia.
OUTWARD = {'Router': ('El router no contesta', 'Comprobar que el router está encendido.'),
           'Internet': ('Sin Internet', 'El router contesta: revisar la línea o llamar al operador.'),
           'DNS': ('El DNS no responde', 'Hay Internet, pero no se resuelven nombres: revisar tu servidor DNS.')}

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
    down = [row.get('nombre', '-') for row in gateways]
    for own in OUTWARD:                       # sin OPNsense: si cae el router, lo demás es consecuencia
        if own in down:
            down = [name for name in down if name == own or name not in OUTWARD]
    for name in down:
        title, advice = OUTWARD.get(name, ('Salida a Internet caída', 'Revisar el router o la línea en OPNsense.'))
        found['Salida|' + name] = problem('Salida', name, '', 'Sin conexión', now, CRITICAL, title, advice,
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


def public_ip():
    """La IP con la que se sale a Internet, preguntada a Cloudflare o a otro (como en el panel)."""
    for service in ('https://www.cloudflare.com/cdn-cgi/trace', 'https://api.ipify.org'):
        try:
            with urllib.request.urlopen(service, timeout=8) as answer:
                found = re.search(r'^(?:ip=)?([^=\s]+)$', answer.read(4096).decode(), re.M)
            if found:
                return found.group(1)
        except OSError as exc:
            print('IP pública:', type(exc).__name__, file=sys.stderr)
    return ''


def uses_cloudflare(path=None):
    """¿Cuenta los ataques Cloudflare? Si no, los cuenta Nginx, que no para ninguno."""
    try:
        return bool(json.loads((path or INSIDE_CONFIG.with_name('guard.json')).read_text(encoding='utf-8')).get('cf'))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True


def ip_change(state, lookup, now):
    """La tarjeta si la IP ha cambiado. Las tres últimas vistas cuentan como tuyas.

    Sin respuesta, o si contesta por IPv6, no se toca nada: no sería un cambio.
    """
    global OWN
    known = state.setdefault('ip', {})
    seen = known.setdefault('seen', [])
    message = None
    if now - known.get('at', 0) >= IP_EVERY:
        known['at'] = now
        try:
            address = ipaddress.ip_address(lookup())
        except Exception as exc:
            print('IP pública:', type(exc).__name__, file=sys.stderr)
            address = None
        if address is not None and address.version == 4 and not any(address in ipaddress.ip_network(net) for net in NOT_YOURS):
            new = str(address)
            if seen and seen[-1] != new:
                message = ip_card(seen[-1], new, now)
            if not seen or seen[-1] != new:
                seen[:] = [ip for ip in seen if ip != new][-2:] + [new]
    OWN = tuple(dict.fromkeys(tuple(OWN) + tuple(seen)))
    return message


def ip_card(before, after, now):
    advice = 'Revisa lo que apunte a la anterior: DNS y WireGuard.'
    text = ('🟠 <b>ATENCIÓN · Ha cambiado tu IP pública</b>\n\n'
            f'<blockquote><b>Antes:</b> {html.escape(before)}\n<b>Ahora:</b> {html.escape(after)}'
            f'</blockquote>\n➜ {advice}')
    art = dict(tone='warn', title='Atención · Ha cambiado tu IP pública', subtitle=after,
               stamp=stamp(now), metrics=[],
               rows=[('warn', f'Ahora: {after}', f'Antes: {before}'),
                     (None, 'Siguiente paso', advice)])
    return {'text': text, 'art': art,
            'buttons': [{'text': 'Abrir panel', 'url': f'{GRAFANA}/d/infra-inicio'}]}


def mine():
    """Filtro de Loki que deja fuera tus propias IP."""
    return ' | ip!~`' + '|'.join(re.escape(ip) for ip in OWN) + '`' if OWN else ''


def event(key, subject, state, level, title, advice, board, now, detail=''):
    web = subject if re.fullmatch(r'[\w-]+(\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}', subject) else ''
    return key, problem('Suceso', subject, detail, state, now, level, title, advice, board, web)


def origins(ask, webs):
    """Desde qué IP llegan los bloqueos de cada web. Si no se sabe, el aviso sale igual."""
    webs = [web for web in webs if re.fullmatch(r'[\w.-]+', web)]
    if not webs:
        return {}
    try:
        rows = ask('topk by(web)(4, sum by(web,ip,pais)(count_over_time({job="infra_waf"} '
                   '| json web="web",ip="ip",pais="pais" | web=~`' + '|'.join(map(re.escape, webs)) + '` [10m])))')
    except Exception as exc:
        print('IP del ataque:', type(exc).__name__, file=sys.stderr)
        return {}
    found = {}
    for labels, value in sorted(rows, key=lambda row: -row[1]):
        ip, code = labels.get('ip'), labels.get('pais', '')
        if ip:
            place = 'es tu IP' if ip in OWN else COUNTRIES.get(code, code)
            found.setdefault(labels.get('web'), []).append([ip, place, round(value)])
    return found


def origin_lines(item):
    """(IP, lo demás) de las tres que más; con una sola no hace falta repetir la cuenta."""
    who = item.get('who') or []
    return [(ip, ' · '.join(filter(None, [place, '' if len(who) == 1 else f'{count} bloqueos'])))
            for ip, place, count in who[:3]]


def origin_text(item):
    # Como código: Telegram la copia al tocarla.
    return [f'<code>{html.escape(ip)}</code>' + (' · ' + html.escape(rest) if rest else '')
            for ip, rest in origin_lines(item)]


def first_origin(item):
    """La que más, para cuando la tarjeta lleva varios avisos."""
    who = item.get('who') or []
    return [(who[0][0], ' y otras' if len(who) > 1 else '')] if who else []


def answered(ask, webs):
    """Qué contestó cada web a esos intentos: {web: [(código, veces)]}."""
    found = {}
    try:
        rows = ask('sum by(web,estado)(count_over_time({job="infra_waf"} | json web="web",estado="estado" [10m]))')
    except Exception as exc:
        print('Respuesta de la web:', type(exc).__name__, file=sys.stderr)
        rows = []
    for labels, value in sorted(rows, key=lambda row: -row[1]):
        if labels.get('web') in webs and labels.get('estado'):
            found.setdefault(labels['web'], []).append((labels['estado'], round(value)))
    return found


def seen_by_nginx(web, total, codes, now):
    """Un ataque sin Cloudflare: lo que importa es que nadie lo para y qué ha contestado la web."""
    said = [f'{code} ({count})' for code, count in codes[:3]]
    said = ' y '.join(filter(None, [', '.join(said[:-1]), said[-1]])) if said else ''
    entered = any(code.startswith('2') for code, _ in codes)
    return event('Intento|' + web, web, f'{total} intentos en 10 min', CRITICAL if entered else WARNING, 'Intentos de ataque',
                 'Nadie lo está bloqueando.' + (f' La web respondió {said}.' if said else '')
                 + (' Mirar qué ha enseñado.' if entered else ' Si sigue, bloquear la IP en el router.'), 'infra-cloudflare', now)


def events(ask, now, live=(), cloudflare=True, proxy=True):
    """Cada consulta a Loki devuelve filas (etiquetas, valor).

    `live`: webs que han contestado en las últimas 24 h; sin la lista se avisa de todas.
    `cloudflare`: si los ataques los cuenta (y los para) él; si no, salen del registro de Nginx.
    `proxy`: si hay un Nginx del que leerlos.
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
        if not cloudflare:
            advice = advice.replace('en Cloudflare', 'en el router')
        found.append(event(f'{title}|{subject}', subject, state, WARNING, title, advice, board, now))
    attacks = [(labels.get('web', '-'), round(value)) for labels, value in
               ask('sum by(web)(count_over_time({job="infra_waf"} | json web="web" '
                   f'[10m])) >= {ATTACK}') if not live or labels.get('web', '-') in live]
    who = origins(ask, [web for web, _ in attacks]) if attacks else {}
    codes = answered(ask, [web for web, _ in attacks]) if attacks and not cloudflare else {}
    for web, total in attacks:
        if not cloudflare:
            key, item = seen_by_nginx(web, total, codes.get(web, []), now)
            item.update(who=who.get(web, []), total=total)
            found.append((key, item))
            continue
        key, item = event('Ataque|' + web, web, f'{total} bloqueos en 10 min', WARNING, 'Ataque en Cloudflare',
                          'Cloudflare ya lo está parando.' if web in who else
                          'Cloudflare lo está parando; mirar quién es.', 'infra-cloudflare', now)
        item.update(who=who.get(web, []), total=total)
        found.append((key, item))
    for labels, _ in ask('sum by(web,ip,ruta,estado)(count_over_time({job="npm"} | json web="web",'
                         'ip="ip",ruta="ruta",estado="estado" | ruta=~`' + SECRETS + '` '
                         f'| estado=~"2.." | ip!="{MONITORING}"{mine()} [5m]))'):
        web = labels.get('web', '-')
        found.append(event(f"Secreto|{web}|{labels.get('ruta')}", web,
                           f"Respuesta {labels.get('estado')} a {labels.get('ip', '-')}", CRITICAL,
                           'Secretos respondidos',
                           'Abrir la ruta: si enseña datos, cambiar las claves.',
                           'infra-cloudflare', now, labels.get('ruta', '')))
    if not cloudflare:
        if proxy and not any(value for _, value in ask(
                'sum(count_over_time({job="infra_guard"} | json ataques="ataques" | ataques="OK" [20m]))')):
            found.append(event('Recogida|Ataques', 'Nginx', 'Sin datos desde hace 20 min', WARNING, 'Ataques sin recogida',
                               'Revisar infra-guard.service en el CT de Monitoring.', 'infra-cloudflare', now))
        return dict(found)
    working = ask('sum(count_over_time({job="infra_guard"} | json cloudflare="cloudflare" '
                  '| cloudflare="OK" [20m]))')
    if not working or not working[0][1]:
        found.append(event('Recogida|Cloudflare', 'Cloudflare', 'Sin datos desde hace 20 min',
                           WARNING, 'Cloudflare sin recogida',
                           'Revisar infra-guard.service en el CT de Monitoring.', 'infra-cloudflare', now))
    return dict(found)


def stamp(now):
    return local(now).strftime('%d/%m · %H:%M')


def own_activity(get, now):
    """Lo último que ha contado el agente del nodo, o None. Lo escribe bot/cuaderno.py."""
    try:
        found = get(LOKI + 'query_range?' + urllib.parse.urlencode(
            {'query': '{job="infra_atalaya", tipo="hoy"}', 'limit': 1, 'start': int(now) - 86400, 'end': int(now) + 60}))['result']
        return json.loads(found[0]['values'][0][1])
    except (LookupError, ValueError, TypeError):
        return None


def many(number, one, more):
    return f'{number} {one if number == 1 else more}'


def alone(own, now):
    """Lo que Atalaya ha hecho sin ti desde ayer: (texto, frase corta para la imagen)."""
    review = own.get('repaso') or {}
    if now - review.get('hora', 0) > 20 * 3600:
        return '🤖 <b>Por su cuenta:</b> la revisión de hoy no ha llegado', ''
    done = [many(review['cambios'], 'cambio correcto', 'cambios correctos') if review['cambios'] else '',
            many(review['fallidos'], 'fallido', 'fallidos') if review['fallidos'] else '',
            many(review['eliminadas'], 'fallo eliminado y verificado', 'fallos eliminados y verificados') if review['eliminadas'] else '']
    lines = [', '.join(filter(None, done)) or 'sin cambios']
    if review.get('investigadas'):
        lines.append(many(review['investigadas'], 'problema investigado', 'problemas investigados')
                     + (', ' + many(review['resueltas'], 'resuelto', 'resueltos') if review.get('resueltas') else ''))
    left = [f"{review['total']} sin resolver" if review.get('total') else '',
            many(own['aprobacion'], 'espera tu botón', 'esperan tu botón') if own.get('aprobacion') else '',
            f"{own['verificar']} por verificar" if own.get('verificar') else '']
    if any(left):
        lines.append('Queda: ' + ' · '.join(filter(None, left)))
    lines += ['⚠️ ' + str(text) for text in review.get('sin_ejecutar', [])[:4]]
    short = many(review['eliminadas'], 'fallo eliminado', 'fallos eliminados') if review['eliminadas'] else ''
    return '🤖 <b>Por su cuenta:</b> ' + '\n      '.join(html.escape(line, quote=False) for line in lines), short


def summary(prometheus, loki, patches, names, opened, now, hourly=(), cloudflare=True, proxy=True, own=None):
    """La tarjeta de las 09:00. Lo que no se usa (webs, ataques) no se cuenta."""
    counted = 'Bloqueos 24 h' if cloudflare else 'Intentos 24 h'
    attacked = cloudflare or proxy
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
        (webs or proxy) and f'🌐 <b>Webs:</b> {len(webs) - len(down)} de {len(webs)}'
        + (esc(' · caídas: ' + ', '.join(down)) if down else ''),
        f'🚨 <b>Incidencias abiertas:</b> {len(opened)}',
        attacked and f'🛡 <b>{counted}:</b> {round(sum(v for _, v in blocks))}'
        + (f"\n      el que más: {esc(blocks[0][0].get('web', '-'))}" if blocks else ''),
        '🔧 <b>Parches de ayer y hoy</b>\n'
        + (f"<blockquote>{esc(chr(10).join(patched))}</blockquote>" if patched else 'ninguno'),
        f"🔒 <b>Seguridad pendiente:</b> {esc(', '.join(pending) or 'nada')}"]
    told, removed = alone(own, now) if own else ('', '')
    parts.insert(-1, told)
    total = round(sum(v for _, v in blocks))
    up = sorted(((value, labels.get('web', '-')) for labels, value in
                 prometheus('avg by(web)(avg_over_time(probe_success[24h]))')))
    if down:
        title, tone = f'{len(down)} de {len(webs)} webs caídas', 'bad'
    elif opened:
        title, tone = f'Incidencias abiertas: {len(opened)}', 'warn'
    else:
        title, tone = 'Todo en orden', 'good'
    rows = [('good', line[2:], 'Parche de ayer u hoy') for line in patched[:3]]
    if removed:
        rows.append(('good', removed, 'Comprobado en un análisis posterior'))
    if pending:
        rows.append(('warn', 'Seguridad pendiente', ', '.join(pending)))
    art = dict(summary=True, tone=tone, title=title, subtitle='Resumen de las últimas 24 horas',
               stamp=stamp(now), rows=rows, series=list(hourly) if attacked else [],
               series_label='Bloqueos en Cloudflare por hora' if cloudflare else 'Intentos de ataque por hora' if proxy else '', bars_label='Disponibilidad 24 h',
               metrics=[('Webs en pie', f'{len(webs) - len(down)} / {len(webs)}', 'bad' if down else 'good')] * bool(webs or proxy)
                       + [('Incidencias', str(len(opened)), 'warn' if opened else 'good')]
                       + [(counted, f'{total:,}'.replace(',', '.'), None)] * attacked,
               bars=[(web, value, f'{value * 100:.1f} %'.replace('.', ','),
                      'good' if value >= 0.999 else 'warn' if value >= 0.95 else 'bad')
                     for value, web in up[:8]])
    short = '📋 <b>Resumen diario</b>'
    if down:
        short += '\nCaídas: ' + esc(', '.join(down))
    return {'text': '📋 <b>Resumen diario</b>\n\n' + '\n\n'.join(filter(None, parts)), 'caption': short, 'art': art,
            'buttons': [{'text': 'Abrir panel', 'url': f'{GRAFANA}/d/infra-inicio'}]
            + ([{'text': 'Ver las investigaciones', 'url': f'{GRAFANA}/d/infra-agentes?dtab=Investigaciones'}] if own else [])}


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
            rows.append(html.escape(f"• {item['title']}: {detail}".rstrip(': '))
                        + ''.join(f' · <code>{html.escape(ip)}</code>{more}' for ip, more in first_origin(item)))
    elif not resolved:
        field('Estado', worst['state'])
        if worst['detail']:
            field('Ruta' if worst['web'] else 'Elemento', worst['detail'])
        rows += ['<b>IP:</b> ' + line for line in origin_text(worst)]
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
    tone = 'good' if resolved else 'bad' if level == 'CRÍTICO' else 'warn'
    metrics = []
    if resolved:
        metrics = [('Duración', span(max(i['gone'] for i in items) - started), 'good')]
    elif worst['kind'] not in ('Parche', 'Suceso'):
        metrics = [('Desde', clock(started), None), ('Hace', span(now - started), tone)]
    if len(items) > 1:
        lines = [(tone, i['title'], (i['detail'] or i['state'])
                  + ''.join(f' · {ip}{more}' for ip, more in first_origin(i)))
                 for i in items[:5]]
    else:
        detail = ('Ruta: ' if worst['web'] and worst['detail'] else '') + worst['detail']
        named = origin_lines(worst)
        if len(named) == 1:
            detail = ' · '.join(filter(None, named[0]))
        elif named:
            rest = worst['total'] - sum(count for *_, count in worst['who'][:3])
            detail = f'{rest} de ellos, desde otras IP' if rest > 0 else f'Desde {len(named)} IP'
        lines = [(tone, 'Vuelve a funcionar' if resolved else worst['state'], detail)]
        lines += [(tone, ip, rest) for ip, rest in named] if len(named) > 1 else []
    if advice:
        lines.append((None, 'Siguiente paso', ' '.join(advice)))
    art = dict(tone=tone, title=f'{level.capitalize()} · {title}', subtitle=worst['subject'],
               stamp=stamp(now), metrics=metrics, rows=lines)
    return {'text': text, 'buttons': buttons, 'art': art}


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


def run(path, get, send_card, now, lookup=None, cloudflare=True):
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
    # Antes de mirar los sucesos: la IP nueva ya no debe contar como un extraño.
    changed = ip_change(state, lookup, now) if lookup else None
    if changed:
        extra.append(changed)
    try:
        live = {labels.get('web') for labels, value in rows(
            PROMETHEUS, 'max by(web)(max_over_time(probe_success[24h]))') if value}
        proxy = cloudflare or bool(query('count(infra_web)'))
        happened = events(loki, now, live, cloudflare, proxy)
        today = local(now).strftime('%Y-%m-%d')
        if local(now).hour == 9 and state.get('summary') != today:
            try:
                series = get(LOKI + 'query_range?' + urllib.parse.urlencode(
                    {'query': 'sum(count_over_time({job="infra_waf"}[1h]))', 'start': int(now) - 86400,
                     'end': int(now), 'step': 3600}))['result']
                hourly = [float(v) for _, v in series[0]['values']]
            except Exception:       # sin la curva, el resumen sale igual
                hourly = []
            extra.append(summary(lambda expr: rows(PROMETHEUS, expr), loki, patches, names,
                                 state.get('open', {}), now, hourly, cloudflare, proxy, own_activity(get, now)))
            state['summary'] = today
    except Exception as exc:
        print('Loki:', type(exc).__name__, getattr(exc, 'code', ''), file=sys.stderr)
    cycle(state, alerts, patches, names, send_card, now, gateways, happened, extra)
    save(path, state)


# --- Telegram -------------------------------------------------------------

def multipart(fields, files):
    """Formulario para subir la imagen, sin librerías de fuera."""
    mark = uuid.uuid4().hex
    body = b''
    for name, value in fields.items():
        value = value if isinstance(value, str) else json.dumps(value)
        body += f'--{mark}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
    for name, data in files.items():
        body += (f'--{mark}\r\nContent-Disposition: form-data; name="{name}"; filename="{name}.png"'
                 '\r\nContent-Type: image/png\r\n\r\n').encode() + data + b'\r\n'
    return f'multipart/form-data; boundary={mark}', body + f'--{mark}--\r\n'.encode()


def bot(token):
    def post(method, body, files=None):
        kind, data = multipart(body, files) if files else ('application/json', json.dumps(body).encode())
        request = urllib.request.Request(f'https://api.telegram.org/bot{token}/{method}', data,
                                         {'Content-Type': kind})
        with urllib.request.urlopen(request, timeout=12) as response:
            return json.load(response)['result']
    return post


def caption(text):
    """Pie breve de la imagen: qué, dónde, qué hacer y lo que se copia (IP y rutas)."""
    quote = re.search(r'<blockquote>(.*?)</blockquote>', text, re.S)
    if not quote:
        return text
    keep = [line for line in quote[1].split('\n')
            if line.startswith('<b>Ruta:') or '<code>' in line or re.search(r'\d+\.\d+\.\d+\.\d+', line)]
    parts = [text[:quote.start()].strip(), '\n'.join(keep), text[quote.end():].strip()]
    return '\n'.join(part for part in parts if part)


def draw(art):
    sys.path.insert(0, str(LIB))
    import tarjetas
    out = io.BytesIO()
    tarjetas.card(art).save(out, 'PNG')
    return out.getvalue()


def send(post, chat, message, render=None, mode='texto'):
    art = message.get('art')
    buttons = message.get('buttons')
    if render and art and (mode == 'grafico' or mode == 'auto' and (art.get('tone') == 'bad'
                                                                    or art.get('summary'))):
        try:
            short = message.get('caption') or caption(message['text'])
            if len(short) > 1024:
                raise ValueError('pie demasiado largo')
            picture = dict(chat_id=chat, caption=short, parse_mode='HTML')
            if buttons:
                picture['reply_markup'] = {'inline_keyboard': [buttons]}
            return post('sendPhoto', picture, {'photo': render(art)})
        except Exception as exc:       # sin imagen, el aviso sale igual en texto
            print('Tarjeta gráfica:', type(exc).__name__, getattr(exc, 'code', ''), file=sys.stderr)
    body = dict(chat_id=chat, text=message['text'], parse_mode='HTML',
                disable_web_page_preview=True)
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


def inbox(*args, data=None, quiet=False):
    """Orden dentro del contenedor collector; devuelve el código de salida."""
    return subprocess.run(['docker', 'compose', 'exec', '-T', 'collector', *args], input=data,
                          cwd=BASE, check=False,
                          stderr=subprocess.DEVNULL if quiet else None).returncode


# La imagen no lleva «pip», para que no cuente sus fallos: se usa el que Python trae guardado, sin instalarlo.
PIP = ("import ensurepip, pathlib, runpy, sys; sys.path.insert(0, str(next(pathlib.Path(ensurepip.__file__).parent.glob('_bundled/pip-*.whl')))); "
       "sys.argv[0] = 'pip'; runpy.run_module('pip', run_name='__main__')")


def graphics():
    """Pillow y la fuente Inter, en la carpeta de datos del collector: su imagen no se toca."""
    def fonts():
        listed = subprocess.run(['dpkg', '-L', 'fonts-inter'], capture_output=True, text=True).stdout
        found = {}
        for path in listed.split():
            name = Path(path).name
            if name.endswith(('.otf', '.ttf', '.ttc')):
                found[name] = Path(path)
        return found

    if not fonts():
        subprocess.run(['apt-get', 'install', '-y', '-qq', 'fonts-inter'], check=True)
    files = {name: path.read_bytes() for name, path in fonts().items()
             if name.startswith(('Inter-Regular.', 'Inter-SemiBold.', 'InterVariable.', 'Inter.'))}
    files['tarjetas.py'] = DRAWER.read_bytes()
    for name, data in files.items():
        if inbox('sh', '-c', 'mkdir -p "$1" && cat > "$1/$2"', 'sh', LIB.as_posix(), name, data=data):
            raise SystemExit('No se pudo copiar ' + name)
    check = (f"import sys; sys.path.insert(0, '{LIB.as_posix()}'); import PIL; "
             f"sys.exit(PIL.__version__ != '{PILLOW}')")
    if inbox('python', '-c', check, quiet=True) and inbox('python', '-c', PIP, 'install', '--no-cache-dir', '-q', '--upgrade',
                                             '--target', LIB.as_posix(), 'Pillow==' + PILLOW):
        raise SystemExit('No se pudo instalar Pillow')
    # pip deja la ficha de la versión anterior, y Trivy seguiría contando sus fallos.
    inbox('sh', '-c', 'find "$1" -maxdepth 1 -iname "pillow-*.dist-info" ! -iname "pillow-$2.dist-info" '
                      '-exec rm -rf {} +', 'sh', LIB.as_posix(), PILLOW)
    proof = (f"import sys; sys.path.insert(0, '{LIB.as_posix()}'); import tarjetas; "
             "tarjetas.card({'title': 'prueba'})")
    if inbox('python', '-c', proof):
        raise SystemExit('La tarjeta de prueba no se ha podido dibujar')
    print('Tarjetas gráficas listas.')


def inside(action):
    """Acciones que se ejecutan en el CT de Monitoring."""
    if action == 'comprobar':
        for line in conflicts(BASE):
            print(line)
        return 1 if conflicts(BASE) else 0
    if action == 'graficos':
        graphics()
        return 0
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


def countries():
    """Los nombres de país, los mismos que usan los paneles."""
    spec = importlib.util.spec_from_file_location('paneles', Path(__file__).with_name('grafana-elite.py'))
    panels = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(panels)
    return panels.COUNTRIES


def node(action):
    global CT
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ajustes                      # solo en el nodo; dentro del CT no existe
    cfg = ajustes.load()
    CT = str(cfg['monitoring_ct'])
    source = Path(__file__).read_text(encoding='utf-8')
    if action in ('instalar', 'actualizar'):
        drawer = Path(__file__).with_name('tarjetas.py').read_text(encoding='utf-8')
        mode = cfg.get('telegram_modo', 'grafico')
        if mode not in ('texto', 'grafico', 'auto'):
            raise SystemExit('telegram_modo debe ser texto, grafico o auto.')
        if not cfg['monitoring_ip']:
            raise SystemExit('Falta la IP de Monitoring en la configuración de atalaya.')
        source = ajustes.localize(source, GRAFANA=ajustes.grafana(cfg),
                                  MONITORING=cfg['monitoring_ip'], COUNTRIES=countries(),
                                  OWN=tuple(cfg.get('ips_propias', ())), MODE=mode)
    if action == 'instalar':
        copy(SCRIPT, source)
        if remote('comprobar'):
            raise SystemExit('Desactiva antes esos envíos para no recibir avisos duplicados.')
        token, chat = ask_telegram()
        copy(CONFIG, json.dumps({'token': token, 'chat': chat}))
        copy(DRAWER, drawer)
        done = remote('activar')
        remote('graficos')
        return done
    if action == 'actualizar':
        copy(SCRIPT, source)
        copy(DRAWER, drawer)
        if remote('graficos'):
            print('Sin tarjetas gráficas por ahora: los avisos siguen saliendo en texto.')
        print('Script actualizado; el token no cambia. Se aplica en el próximo minuto.')
        return 0
    return remote('probar' if action == 'probar' else 'quitar')


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('accion', choices=('instalar', 'actualizar', 'probar', 'revertir', 'comprobar',
                                           'activar', 'quitar', 'graficos', 'ciclo', 'ejemplo'))
    parser.add_argument('--dentro', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.accion in ('ciclo', 'ejemplo'):
        config = json.loads(INSIDE_CONFIG.read_text(encoding='utf-8'))
        post = bot(config['token'])

        def deliver(message):
            send(post, config['chat'], message, draw, MODE)

        if args.accion == 'ciclo':
            run(STATE, fetch, deliver, time.time(), public_ip, uses_cloudflare())
        else:
            for message in examples(time.time()):
                deliver(message)
            print('Enviadas tres tarjetas de ejemplo.')
        return 0
    return inside(args.accion) if args.dentro else node(args.accion)


if __name__ == '__main__':
    sys.exit(main())
