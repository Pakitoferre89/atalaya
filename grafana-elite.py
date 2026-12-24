#!/usr/bin/env python3
"""Rediseño de los paneles 01, 02, 03, 05 y las tablas del 06. Ejecutar en la Shell del nodo Proxmox.

    python3 grafana-elite.py instalar
    python3 grafana-elite.py revertir

Instalar después de grafana-seguridad.py. Si se reinstala el 06, repetir este.
"""
import argparse
import itertools
import json
import re
import shutil
import subprocess
import tempfile
import sys
import urllib.request
from pathlib import Path

BASE = Path('/opt/monitor-compose')
TAG = 'elite'
ATALAYA = 'grafana-atalaya.py'  # portada del 01; en el CT viaja como módulo aparte
ESTILO = 'grafana-estilo.py'    # estilo y pestañas; en el CT llega pegado delante de este
if 'tabbed' not in globals():
    exec(compile(Path(__file__).with_name(ESTILO).read_text(encoding='utf-8'), ESTILO, 'exec'))
if 'atalaya' not in globals():
    import types
    atalaya = types.ModuleType('atalaya')
    atalaya.__file__ = str(Path(__file__).with_name(ATALAYA))
    exec(compile(Path(atalaya.__file__).read_text(encoding='utf-8'), ATALAYA, 'exec'), atalaya.__dict__)
MENU = [('infra-inicio', 'Resumen'), ('infra-servicios', 'Equipos'), ('infra-pve', 'Proxmox'),
        ('infra-npm', 'NPM'), ('infra-cloudflare', 'Cloudflare'),
        ('infra-seguridad', 'Seguridad'), ('infra-agentes', 'Agentes')]
PROM = {'type': 'prometheus', 'uid': 'infra-prom'}
PVE = ('max by(equipo,maquina) (label_replace(label_replace('
       'infra_pve_status{recurso=~"lxc/[0-9]+"} @ end(), '
       '"equipo", "ct-$1", "recurso", "lxc/(.+)"), "maquina", "$1", "nombre", "(.+)") >= bool 0)')
NAMES = ('max by(equipo,maquina) (topk by(equipo) (1, ' + PVE + ')) or on(equipo) '
         'max by(equipo,maquina) (last_over_time(infra_ficha[24h] @ end()) >= bool 0)')
GREY = '#6e7180'


def named(expr):
    return (f'(({expr}) * on(equipo) group_left(maquina) ({NAMES})) '
            f'or ignoring(maquina) label_replace(({expr}), "maquina", "$1", "equipo", "(.+)")')


# --- Piezas ----------------------------------------------------------------

def every(panels):
    for p in panels:
        yield p
        yield from every(p.get('panels', []))


def find(doc, title):
    """Panel instalado cuyo título empieza así; None si esta instalación no lo tiene."""
    return next((p for p in every(doc['panels']) if p.get('title', '').startswith(title)), None)


def place(item, x, y, w, h):
    item['gridPos'] = {'x': x, 'y': y, 'w': w, 'h': h}
    return item


def target(expr, ref='A', table=False, legend=None):
    item = {'datasource': PROM, 'expr': expr, 'refId': ref, 'instant': True, 'range': False}
    if table:
        item['format'] = 'table'
    if legend:
        item['legendFormat'] = legend
    return item


def steps(*pairs):
    return {'mode': 'absolute', 'steps': [{'value': v, 'color': c} for v, c in pairs]}


def chart(kind, title, targets, options, defaults=None, overrides=(), transforms=(),
          description=''):
    return {'type': kind, 'title': title, 'description': description, 'datasource': PROM,
            'targets': targets, 'options': options, 'transformations': list(transforms),
            'fieldConfig': {'defaults': defaults or {}, 'overrides': list(overrides)}}


def stat(title, expr, thresholds, mappings=(), mode='value', link=None, description='', **defaults):
    defaults.update(color={'mode': 'thresholds'}, thresholds=thresholds, mappings=list(mappings))
    defaults.setdefault('decimals', 0)
    if link:
        defaults['links'] = [{'title': 'Abrir', 'url': link}]
    return chart('stat', title, [target(expr)],
                 {'colorMode': mode, 'graphMode': 'none', 'justifyMode': 'center',
                  'reduceOptions': {'calcs': ['lastNotNull']}}, defaults, description=description)


def row(title, y, panels):
    return {'type': 'row', 'title': title, 'collapsed': True,
            'gridPos': {'x': 0, 'y': y, 'w': 24, 'h': 1}, 'panels': panels}


def column(name, **props):
    ids = {'unit': 'unit', 'width': 'custom.minWidth', 'thresholds': 'thresholds',
           'mappings': 'mappings', 'cell': 'custom.cellOptions', 'min': 'min', 'max': 'max',
           'decimals': 'decimals', 'links': 'links'}
    return {'matcher': {'id': 'byName', 'options': name},
            'properties': [{'id': ids[k], 'value': v} for k, v in props.items()]}


def organize(hidden, names):
    return {'id': 'organize', 'options': {
        'excludeByName': {k: True for k in hidden},
        'indexByName': {k: i for i, k in enumerate(names)}, 'renameByName': names}}


# --- 01 · Resumen ----------------------------------------------------------

def item(selector, what, where, severity, detail=None):
    """Una fila de «Qué atender ahora»: qué pasa, dónde y con qué detalle."""
    expr = f'label_replace({selector}, "que", "{what}", "", "")'
    expr = f'label_replace({expr}, "donde", "$1", "{where}", "(.*)")'
    if detail:
        expr = f'label_replace({expr}, "detalle", "$1", "{detail}", "(.*)")'
    return f'(max by(que,donde,detalle) ({expr}) * 0 + {severity})'


def attention():
    def alert(name):
        return f'ALERTS{{alertstate="firing",alertname="{name}"}}'

    def host(expr):
        return named(expr)

    return ' or '.join([
        item(alert('ServicioInaccesible'), 'Web o servicio inaccesible', 'instance', 2, 'ruta'),
        item(host(alert('ServicioFallido')), 'Servicio fallido', 'maquina', 2, 'servicio'),
        item(host(alert('AgenteSinDatos')), 'El equipo no informa', 'maquina', 2),
        item(host(alert('DockerNoSaludable')), 'Contenedor no saludable', 'maquina', 2, 'contenedor'),
        item(host(alert('ContenedorDetenido')), 'Contenedor detenido', 'maquina', 2, 'contenedor'),
        item(host(alert('RecursosElevados')), 'Disco o memoria al límite', 'maquina', 2),
        item(host(alert('CPUAlta')), 'CPU muy alta', 'maquina', 1),
        item(alert('CertificadoProximoACaducar'), 'Certificado a punto de caducar', 'instance', 2),
        item(alert('NginxSinEstado'), 'Nginx no responde', 'alertname', 2),
        item(host('infra_disk > 80 <= 85'), 'Disco por encima del 80 %', 'maquina', 1),
        item(host('infra_reinicio > 0'), 'Reinicio pendiente', 'maquina', 1),
        item(host('infra_aplicacion{nombre="Parches",dependencia!~"Actualizado.*"}'),
             'Parches sin aplicar', 'maquina', 2, 'dependencia'),
    ])


def summary(doc):
    query = attention()
    verdict = stat('Estado general', f'count({query}) or vector(0)',
                   steps((None, 'green'), (1, 'orange')),
                   [{'type': 'value', 'options': {'0': {'text': '✔ Todo correcto'}}}],
                   mode='background', unit='suffix: por atender')
    webs = stat('Webs operativas', 'count(min by(web) (probe_success) == 1) or vector(0)',
                steps((None, 'text')), description='Responden por todos sus trayectos.')
    total = stat('Vigiladas', 'count(count by(web) (probe_success))', steps((None, 'text')))
    hosts = stat('Equipos', 'sum((time() - infra_ultimo) < bool 180)',
                 steps((None, 'text')))
    uptime = stat('Disponibilidad · 24 h', 'avg(100 * avg_over_time(probe_success[24h]))',
                  steps((None, 'red'), (95, 'orange'), (99.5, 'green')), unit='percent', decimals=1)
    cve = stat('CVE críticos', 'sum(infra_cve_total{prioridad="critica"}) or vector(0)',
               steps((None, 'green'), (1, 'orange')), link='/d/infra-seguridad',
               description='Se tratan en Seguridad; no cuentan como avería.')
    cards = [(verdict, 6), (webs, 4), (total, 3), (hosts, 3), (uptime, 4), (cve, 4)]
    panels, x = [], 0
    for card, width in cards:
        panels.append(place(card, x, 0, width, 4))
        x += width

    links = stat('Salidas a Internet', 'infra_gateway', steps((None, 'red'), (1, 'green')),
                 [{'type': 'value', 'options': {'0': {'text': 'Caída'}, '1': {'text': 'Activa'}}}],
                 mode='background', description='Las de OPNsense o, sin él, lo que prueba el colector cada minuto.')
    links['targets'] = [target('infra_gateway', legend='{{nombre}}')]
    links['options'].update(textMode='value_and_name', orientation='vertical',
                            text={'titleSize': 14, 'valueSize': 20})
    links['fieldConfig']['defaults']['noValue'] = 'Sin datos'
    panels.append(place(links, 0, 4, 24, 3))

    urgency = [{'type': 'value', 'options': {
        '1': {'text': '● Revisar', 'color': 'yellow', 'index': 1},
        '2': {'text': '● Ahora', 'color': 'red', 'index': 0}}}]
    todo = chart('table', 'Qué atender ahora', [target(query, table=True)],
                 {'cellHeight': 'sm', 'sortBy': [{'displayName': 'Urgencia', 'desc': True}]},
                 {'noValue': '—'},
                 [column('Urgencia', mappings=urgency, cell={'type': 'color-text'}, width=110),
                  column('Qué pasa', width=260)],
                 [organize(['Time'], {'Value': 'Urgencia', 'que': 'Qué pasa', 'donde': 'Dónde',
                                      'detalle': 'Detalle'})])
    panels.append(place(todo, 0, 7, 24, 11))

    history = dict(target('min by(web) (probe_success)', legend='{{web}}'), instant=False, range=True)
    timeline = chart('state-timeline', 'Disponibilidad por web', [history],
                     {'showValue': 'never', 'rowHeight': 0.8, 'mergeValues': True,
                      'legend': {'showLegend': False}},
                     {'color': {'mode': 'thresholds'}, 'thresholds': steps((None, 'red'), (1, 'green')),
                      'custom': {'fillOpacity': 75, 'lineWidth': 0},
                      'mappings': [{'type': 'value', 'options': {'0': {'text': 'Caída'},
                                                                 '1': {'text': 'Activa'}}}]})
    panels.append(place(timeline, 0, 18, 16, 8))
    certificates = chart(
        'bargauge', 'Certificados TLS · días restantes',
        [target('sort(min by(web) (probe_ssl_earliest_cert_expiry - time()) / 86400)',
                legend='{{web}}')],
        {'orientation': 'horizontal', 'displayMode': 'basic', 'reduceOptions': {'calcs': ['lastNotNull']}},
        {'decimals': 0, 'min': 0, 'max': 90, 'color': {'mode': 'thresholds'},
         'thresholds': steps((None, 'red'), (15, 'orange'), (30, 'green'))})
    panels.append(place(certificates, 16, 18, 8, 8))

    for index, title in enumerate(('Mayor latencia', 'RAM utilizada', 'Disco raíz')):
        found = find(doc, title)
        if found:
            panels.append(place(found, index * 8, 26, 8, 7))
    detail, y = [], 34
    for title in ('Sondas · estado', 'Disponibilidad por trayecto', 'Plataforma'):
        found = find(doc, title)
        if found:
            detail.append(place(found, 0, y, 24, 8))
            y += 8
    panels.append(row('Detalle: sondas, trayectos y registro de alertas', 33, detail))
    return panels


# --- 02 · Equipos ----------------------------------------------------------

def resources():
    percent = steps((None, 'green'), (75, 'orange'), (90, 'red'))
    queries = [
        ('B', 'RAM', 'infra_memory{equipo=~"$equipo"}'),
        ('C', 'Disco', 'infra_disk{equipo=~"$equipo"}'),
        ('E', 'Encendido', 'infra_uptime{equipo=~"$equipo"}'),
        ('F', 'Paquetes pendientes', 'infra_apt{equipo=~"$equipo"}'),
    ]
    # La CPU la mide Proxmox: la calculada dentro del CT sale negativa tras un reinicio.
    cpu = ('max by(maquina) (label_replace(100 * infra_pve_cpu{recurso=~"lxc/.+"}, '
           '"maquina", "$1", "nombre", "(.+)")) and on(maquina) '
           f'({named("infra_memory" + chr(123) + "equipo=~" + chr(34) + "$equipo" + chr(34) + chr(125))})')
    targets = [target(cpu, 'A', table=True)]
    targets += [target(f'max by(maquina) ({named(expr)})', ref, table=True) for ref, _, expr in queries]
    names = {'maquina': 'Equipo'}
    names.update({'Value #A': 'CPU'})
    names.update({f'Value #{ref}': title for ref, title, _ in queries})
    gauge = {'type': 'gauge', 'mode': 'basic', 'valueDisplayMode': 'text'}
    overrides = [column(name, unit='percent', min=0, max=100, decimals=1, thresholds=percent,
                        cell=gauge, width=150) for name in ('CPU', 'RAM', 'Disco')]
    overrides += [column('Encendido', unit='s', decimals=1),
                  column('Paquetes pendientes', decimals=0), column('Equipo', width=190)]
    return chart('table', 'Recursos por equipo', targets,
                 {'cellHeight': 'sm', 'sortBy': [{'displayName': 'Disco', 'desc': True}]},
                 {'noValue': '—', 'color': {'mode': 'thresholds'},
                  'thresholds': steps((None, 'text'))}, overrides,
                 [{'id': 'merge', 'options': {}}, organize(['Time'], names)])


def quiet_when_zero(card, color):
    """Los ceros no llaman la atención; solo colorea cuando hay algo."""
    defaults = card.setdefault('fieldConfig', {}).setdefault('defaults', {})
    defaults.update(color={'mode': 'thresholds'}, thresholds=steps((None, GREY), (1, color)))
    card.setdefault('options', {}).update(colorMode='value', graphMode='none')
    return card


def teams(doc):
    cards = [('En línea', 'green'), ('Con retraso', 'orange'), ('Sin señal', 'red'),
             ('Servicios fallidos', 'red'), ('Contenedores', 'text'), ('Reinicios acumulados', 'yellow')]
    panels = []
    for index, (title, color) in enumerate(cards):
        found = find(doc, title)
        if found:
            panels.append(place(quiet_when_zero(found, color), index * 4, 0, 4, 4))
    y = 4
    directory = find(doc, 'Directorio')
    if directory:
        panels.append(place(directory, 0, y, 24, 10))
        y += 10
    panels.append(place(resources(), 0, y, 24, 11))
    y += 11
    docker = [find(doc, 'Docker · CPU'), find(doc, 'Docker · RAM')]
    for index, found in enumerate(p for p in docker if p):
        panels.append(place(found, index * 12, y, 12, 9))
    y += 9
    for title in ('Servicios del sistema', 'Contenedores Docker', 'Publicaciones de NPM'):
        found = next((p for p in doc['panels'] if p['type'] == 'row' and p['title'] == title), None)
        if found:
            panels.append(place(found, 0, y, 24, 1))
            y += 1
    hidden, inner = [], y + 1
    for title in ('Continuidad', 'Mayor retraso', 'Menor continuidad', 'Cambios de estado'):
        found = find(doc, title)
        if found:
            hidden.append(place(found, 0, inner, 24, 7))
            inner += 7
    panels.append(row('Diagnóstico de los informes', y, hidden))
    return panels


# --- 03 · Proxmox ----------------------------------------------------------

def node(doc):
    table = find(doc, 'Contenedores y máquinas')
    if table:
        for override in table['fieldConfig']['overrides']:
            for prop in override['properties']:
                if prop['id'] == 'mappings' and '0' in prop['value'][0]['options']:
                    prop['value'][0]['options']['0']['color'] = GREY
    stopped = find(doc, 'Detenidos')
    if stopped:
        quiet_when_zero(stopped, 'text')
    reserved = stat(
        'RAM reservada',
        '100 * sum(infra_pve_maxmem{recurso=~"(lxc|qemu)/.+"} and on(recurso) (infra_pve_status == 1)) '
        '/ sum(infra_pve_maxmem{recurso=~"node/.+"})',
        steps((None, 'green'), (90, 'orange'), (100, 'red')), unit='percent',
        description='Memoria asignada a los invitados encendidos frente a la del nodo.')
    top = [p for p in doc['panels'] if p['gridPos']['y'] == 0]
    top.sort(key=lambda p: p['gridPos']['x'])
    top.append(reserved)
    x = 0
    for index, card in enumerate(top):
        width = 24 // len(top) + (1 if index < 24 % len(top) else 0)
        place(card, x, 0, width, card['gridPos']['h'] if 'gridPos' in card else 4)
        x += width
    reserved['gridPos']['h'] = top[0]['gridPos']['h']
    return [reserved] + doc['panels']


# --- 05 · NPM --------------------------------------------------------------

def lift(doc, title, section):
    """Saca un panel de su sección, esté plegada o no, y quita la sección si queda vacía."""
    found = find(doc, title)
    header = next((p for p in doc['panels'] if p['type'] == 'row' and p['title'].startswith(section)), None)
    if found is None or header is None:
        return None
    for group in [doc['panels'], header.get('panels', [])]:
        if found in group:
            group.remove(found)
    start = doc['panels'].index(header)
    following = doc['panels'][start + 1:start + 2]
    if not header.get('panels') and (not following or following[0]['type'] == 'row'
                                     or header.get('collapsed')):
        doc['panels'].remove(header)
    return found


def ranking(panel):
    """Ranking como tabla de dos columnas, nombre entero y barra."""
    targets = panel.get('targets') or []
    source = panel.get('datasource') or (targets and targets[0].get('datasource')) or {}
    loki = isinstance(source, dict) and source.get('type') == 'loki'
    legend = targets[0].get('legendFormat', '') if targets else ''
    label = re.fullmatch(r'\{\{(\w+)\}\}', legend)
    name, value = (label.group(1), 'Value #A') if loki and label else ('Metric', 'Value')
    defaults = panel.get('fieldConfig', {}).get('defaults', {})
    bar = [{'id': 'custom.cellOptions',
            'value': {'type': 'gauge', 'mode': 'basic', 'valueDisplayMode': 'text'}},
           {'id': 'min', 'value': 0},
           {'id': 'color', 'value': defaults.get('color') or {'mode': 'thresholds'}}]
    bar += [{'id': key, 'value': defaults[key]}
            for key in ('max', 'unit', 'decimals', 'thresholds') if key in defaults]
    if 'unit' not in defaults and 'decimals' not in defaults:
        bar.append({'id': 'decimals', 'value': 0})          # recuentos: 34, no 34.0
    named = [{'id': 'custom.align', 'value': 'left'}]
    if legend == '{{destino}}':                              # «equipo · contenedor», muy largos
        named.append({'id': 'custom.width', 'value': 420})
    if defaults.get('links'):
        links = json.loads(json.dumps(defaults['links']))
        for item in links:
            item['url'] = re.sub(r'\$\{__data\.fields\.\w+\}', '${__value.raw}', item['url'])
        named.append({'id': 'links', 'value': links})
    ascending = panel.get('title', '').startswith('Certificados')   # primero el que antes vence
    steps_ = [] if loki else [{'id': 'seriesToRows', 'options': {}}]
    panel.update(
        type='table', options={'showHeader': False, 'cellHeight': 'sm'},
        transformations=steps_ + [
            {'id': 'organize', 'options': {'excludeByName': {'Time': True}, 'indexByName': {},
                                           'renameByName': {}}},
            {'id': 'sortBy', 'options': {'sort': [{'field': value, 'desc': not ascending}]}}],
        fieldConfig={'defaults': {'noValue': defaults.get('noValue') or 'Sin datos'},
                     'overrides': [
                         {'matcher': {'id': 'byName', 'options': name}, 'properties': named},
                         {'matcher': {'id': 'byName', 'options': value}, 'properties': bar}]})


def ranked(panel, empty):
    if panel:
        panel.setdefault('fieldConfig', {}).setdefault('defaults', {})['noValue'] = empty


def web_security(doc):
    first = find(doc, '401 ·')
    if not first:
        return
    group = next((p['panels'] for p in doc['panels'] if first in p.get('panels', [])), doc['panels'])
    base = first['gridPos']['y']
    # El total ya está arriba del panel.
    for repeated in [p for p in group if p['title'] == 'Peticiones' and p['gridPos']['y'] > 0]:
        group.remove(repeated)
    for index, title in enumerate(('401 ·', '403 ·', '404 ·', '429 ·', '5xx ·')):
        card = find(doc, title)
        if card:
            place(card, index * 5, base, 4 if index == 4 else 5, 4)
    timeline = find(doc, 'Respuestas 4xx y 5xx')
    if timeline:
        place(timeline, 0, base + 4, 24, 7)
        timeline['title'] = 'Respuestas 4xx y 5xx  /  Cada 5 min'
        timeline['interval'] = '5m'
        for query in timeline['targets']:
            query['expr'] = query['expr'].replace('[1m]', '[5m]')
        timeline['fieldConfig']['defaults'].setdefault('custom', {}).update(
            drawStyle='bars', fillOpacity=85, lineWidth=0, stacking={'mode': 'normal'})
        timeline['fieldConfig']['overrides'] = [
            {'matcher': {'id': 'byRegexp', 'options': pattern},
             'properties': [{'id': 'color', 'value': {'mode': 'fixed', 'fixedColor': color}}]}
            for pattern, color in (('/401/', 'orange'), ('/403/', 'dark-orange'),
                                   ('/404/', 'yellow'), ('/429/', 'purple'), ('/HTTP 5/', 'red'))]
    rankings = (('Dominios  /  Respuestas', 'Sin errores'), ('Rutas  /', 'Sin rutas con 404'),
                ('IP  /  Más respuestas', 'Sin rechazos'))
    for index, (title, empty) in enumerate(rankings):
        panel = find(doc, title)
        if panel:
            ranked(place(panel, index * 8, base + 11, 8, 8) and panel, empty)


def footer(doc):
    connections = find(doc, 'Conexiones por estado')
    if connections:
        connections['gridPos'].update(x=0, w=24)
        names = {'infra_nginx_lectura': 'Leyendo', 'infra_nginx_escritura': 'Respondiendo',
                 'infra_nginx_espera': 'Esperando'}
        connections['fieldConfig']['overrides'] = [
            column(metric) for metric in names]
        for override, name in zip(connections['fieldConfig']['overrides'], names.values()):
            override['properties'] = [{'id': 'displayName', 'value': name}]
    streams = find(doc, 'Streams')
    diagnosis = next((p for p in doc['panels'] if p['type'] == 'row'
                      and p['title'].startswith('Diagnóstico')), None)
    if streams in doc['panels'] and diagnosis and diagnosis.get('panels'):
        doc['panels'].remove(streams)
        bottom = max(p['gridPos']['y'] + p['gridPos']['h'] for p in diagnosis['panels'])
        diagnosis['panels'].append(place(streams, 0, bottom, 24, 6))


def section(doc, title):
    return next((p for p in doc['panels'] if p['type'] == 'row' and p['title'].startswith(title)
                 and p.get('panels')), None)


def events_table(panel, title, job, hidden, names, overrides, empty):
    """De líneas de registro a tabla: cada dato del JSON en su columna."""
    panel.update(type='table', title=title,
                 targets=[{'datasource': panel.get('datasource'), 'expr': f'{{job="{job}"}}',
                           'refId': 'A', 'queryType': 'range', 'maxLines': 200}],
                 transformations=[
                     {'id': 'extractFields', 'options': {'source': 'Line', 'format': 'json',
                                                         'replace': True}},
                     {'id': 'convertFieldType', 'options': {'conversions': [
                         {'targetField': 'fecha', 'destinationType': 'time'}]}},
                     organize(hidden, names)],
                 options={'cellHeight': 'sm', 'showHeader': True,
                          'sortBy': [{'displayName': 'Hora', 'desc': True}]},
                 fieldConfig={'defaults': {'noValue': empty, 'custom': {'align': 'left'}},
                              'overrides': [column('Hora', unit='time:DD/MM  HH:mm:ss', width=150)]
                              + overrides})


def values(**pairs):
    return [{'type': 'value', 'options': {
        key: {'text': text, 'color': color, 'index': i}
        for i, (key, (text, color)) in enumerate(pairs.items())}}]


COUNTRIES = dict(pair.split(':') for pair in (
    'ES:España,US:Estados Unidos,NL:Países Bajos,DE:Alemania,PL:Polonia,FR:Francia,GB:Reino Unido,'
    'PT:Portugal,IT:Italia,IE:Irlanda,BE:Bélgica,CH:Suiza,SE:Suecia,RO:Rumanía,BG:Bulgaria,'
    'UA:Ucrania,RU:Rusia,LT:Lituania,TR:Turquía,CN:China,HK:Hong Kong,SG:Singapur,IN:India,'
    'JP:Japón,KR:Corea del Sur,VN:Vietnam,ID:Indonesia,IR:Irán,BR:Brasil,AR:Argentina,MX:México,'
    'CA:Canadá,AU:Australia,ZA:Sudáfrica,AD:Andorra,AE:Emiratos Árabes,AT:Austria,CL:Chile,'
    'CO:Colombia,CZ:Chequia,DK:Dinamarca,EG:Egipto,FI:Finlandia,GR:Grecia,HU:Hungría,IL:Israel,'
    'KZ:Kazajistán,LU:Luxemburgo,LV:Letonia,EE:Estonia,MA:Marruecos,MD:Moldavia,MY:Malasia,'
    'NO:Noruega,PA:Panamá,PE:Perú,PK:Pakistán,RS:Serbia,SA:Arabia Saudí,SC:Seychelles,SK:Eslovaquia,'
    'TH:Tailandia,TW:Taiwán,VE:Venezuela,BD:Bangladés,NG:Nigeria,CY:Chipre,IS:Islandia').split(','))


def incidents_section(doc):
    group = section(doc, 'Incidencias ·')
    if not group:
        return
    history = find(doc, 'Historial')
    if not history:
        return
    header = next(p for p in doc['panels'] if p is group)
    header['title'] = 'Incidencias  /  Alertas propias'
    top = min(p['gridPos']['y'] for p in group['panels'])
    events_table(history, 'Historial de incidencias  /  Alertas propias: picos, errores 5xx y accesos denegados',
                 'infra_incident', ['Time', 'ventana'],
                 {'fecha': 'Hora', 'estado': 'Estado', 'tipo': 'Señal', 'web': 'Dominio', 'ip': 'IP',
                  'cantidad': 'Volumen'},
                 [column('Estado', cell=badge(), width=130, mappings=values(
                     Nueva=('Nueva', 'dark-red'), Recordatorio=('Sigue', 'orange'),
                     Resuelta=('Resuelta', 'green')))],
                 'Sin incidencias')
    place(history, 0, top, 24, 5)
    group['panels'] = [history]


def bars(panel, title, expr, unit='short', totals=True, color=None, overrides=()):
    """Barras apiladas, una por ventana de cinco minutos: sin escalones ni huecos raros."""
    panel.update(title=title, interval='5m')
    for query in panel['targets']:
        query['expr'] = expr(query['expr'])
        query.update(instant=False, range=True, queryType='range')
    defaults = {'unit': unit, 'min': 0, 'decimals': 0,
                'custom': {'drawStyle': 'bars', 'fillOpacity': 85, 'lineWidth': 0,
                           'barWidthFactor': 0.8, 'stacking': {'mode': 'normal'}}}
    if color:
        defaults['color'] = {'mode': 'fixed', 'fixedColor': color}
    panel['fieldConfig'] = {'defaults': defaults, 'overrides': list(overrides)}
    panel['options'] = {'legend': {'showLegend': color is None, 'displayMode': 'list',
                                   'placement': 'bottom', 'calcs': ['sum'] if totals else []},
                        'tooltip': {'mode': 'multi', 'sort': 'desc'}}


def trends_section(doc):
    group = section(doc, 'Tendencias')
    if not group:
        return
    # «Respuestas» a secas: hay otros paneles que empiezan igual.
    found = [next((p for p in group['panels'] if p['title'] == t), None)
             for t in ('Respuestas', 'IP únicas cada 5 min', 'Bytes/s')]
    if not all(found):
        return
    responses, visitors, sent = found
    group['panels'] = [p for p in group['panels'] if p['title'] != 'Peticiones cada 5 min']
    top = min(p['gridPos']['y'] for p in group['panels'])
    same = lambda expr: expr
    codes = (('/^2/', 'green'), ('/^3/', 'blue'), ('/^4/', 'orange'), ('/^5/', 'red'),
             ('/^1/', 'purple'))
    bars(responses, 'Respuestas por código  /  Cada 5 min', same, overrides=[
        {'matcher': {'id': 'byRegexp', 'options': pattern},
         'properties': [{'id': 'color', 'value': {'mode': 'fixed', 'fixedColor': color}}]}
        for pattern, color in codes])
    bars(visitors, 'Visitantes distintos  /  Cada 5 min', same, totals=False, color='blue')
    bars(sent, 'Datos enviados  /  Cada 5 min',
         lambda expr: expr.replace('rate(', 'sum_over_time(', 1), unit='decbytes')
    place(responses, 0, top, 12, 8)
    place(visitors, 12, top, 12, 8)
    place(sent, 0, top + 8, 24, 8)


DOMAIN = '`${dominio:raw}(:[0-9]+)?`'   # Cloudflare a veces añade el puerto
JSON_STAGE = re.compile(r'\| json(?: +\w+="\w+"(?:,\w+="\w+")*)?')


def filtered(expr):
    if not re.search('job="(npm|infra_waf|infra_incident)"', expr):
        return expr
    rule = f' | web=~{DOMAIN}'
    if '| json' not in expr:
        return f'{expr} | json{rule}'
    return JSON_STAGE.sub(lambda stage: stage.group(0).rstrip() + rule + ' ', expr)


def link(value):
    return [{'title': 'Ver solo este dominio',
             'url': '/d/infra-npm?${__url_time_range}&var-dominio=' + value}]


def domain_filter(doc, panels):
    for panel in every(panels):
        for query in panel.get('targets', []):
            if query.get('expr'):
                query['expr'] = filtered(query['expr'])
        config = panel.get('fieldConfig', {})
        if panel['type'] == 'bargauge' and 'Dominios' in panel['title']:
            label = 'web'
            config.setdefault('defaults', {})['links'] = link('${__data.fields.%s}' % label)
        for override in config.get('overrides', []):
            if override['matcher'].get('options') == 'Dominio':
                override['properties'].append({'id': 'links', 'value': link('${__value.raw}')})
        if panel['title'].startswith(('Cloudflare  /  Últimos', 'Peticiones recientes')):
            if not any(o['matcher'].get('options') == 'Dominio' for o in config['overrides']):
                config['overrides'].append(column('Dominio', width=230))
                config['overrides'][-1]['properties'].append(
                    {'id': 'links', 'value': link('${__value.raw}')})
    variables = doc.setdefault('templating', {}).setdefault('list', [])
    query = 'label_values(probe_success, web)'
    variables.insert(0, {
        'name': 'dominio', 'label': 'Dominio', 'type': 'query', 'datasource': PROM,
        'definition': query, 'query': {'query': query, 'refId': 'dominio'}, 'refresh': 2,
        'includeAll': True, 'allValue': '.*', 'multi': False, 'allowCustomValue': True, 'sort': 1,
        'current': {'text': 'Todos', 'value': '$__all'}, 'options': []})


PROBES = r'(?i)blackbox[ _-]exporter|"ip":"192\.168\.0\.14"'   # sondas y Monitoring
BLOCKS_ONLY = ('Eventos Cloudflare', 'Vía Cloudflare', 'Diagnóstico  /  Últimos ciclos')


def traffic_only(doc, panels):
    """Lo de Cloudflare vive en el 07: aquí queda el tráfico de las webs."""
    doc['title'] = '05 · NPM | Tráfico y seguridad web'

    def drop(items):
        items[:] = [p for p in items if p['title'] not in BLOCKS_ONLY
                    and not p['title'].startswith('Origen Cloudflare')]
        for item in items:
            drop(item.get('panels', []))

    drop(panels)
    connections = next((p for p in every(panels) if p['title'] == 'Conexiones · global'), None)
    counters = next((p for p in panels if p['title'] == 'Más contadores'), None)
    if connections and counters:
        if connections in counters.get('panels', []):
            counters['panels'].remove(connections)
        if connections not in panels:
            panels.append(connections)
        place(connections, 20, 0, 4, 4)
        if not counters.get('panels'):
            panels.remove(counters)
    for group in [p for p in panels if p['type'] == 'row']:
        if group['title'].startswith('Cloudflare'):
            group['title'] = 'IP y tiempos de respuesta'
            top = group['gridPos']['y'] + 1
            for start, panel in (('Visitantes  /', 0), ('Tiempo medio', 12)):
                found = next((p for p in every(panels) if p['title'].startswith(start)), None)
                if found:
                    place(found, panel, top, 12, 7)
        elif group['title'].startswith('Diagnóstico'):
            if group.get('panels'):
                group['title'] = 'Streams TCP y UDP'
            elif group.get('collapsed'):
                panels.remove(group)
    for variable in doc.get('templating', {}).get('list', []):
        if variable['name'] != 'sonda':
            continue
        variable['query'] = variable['query'].replace(r'(?i)blackbox[ _-]exporter', PROBES)
        for holder in [variable.get('current')] + variable.get('options', []):
            if holder and 'blackbox' in str(holder.get('value')):
                holder['value'] = PROBES
        if 'blackbox' not in str(variable.get('current', {}).get('value')):
            variable['current'] = {'text': 'Ocultar sondas', 'value': PROBES}


def proxy(doc):
    wanted = ('Peticiones', 'IP únicas', 'Respuestas 4xx', 'Respuestas 5xx', 'Activas ahora',
              'Eventos Cloudflare')
    web_security(doc)
    footer(doc)
    incidents_section(doc)
    trends_section(doc)
    timing = find(doc, 'Tiempo medio de respuesta')
    if timing:
        # Un websocket (101) dura lo que la sesión: no es lo que tarda en responder la web.
        for query in timing['targets']:
            query['expr'] = query['expr'].replace('| json', '| json | estado!="101"')
    recent = lift(doc, 'Peticiones recientes', 'Peticiones · detalle')
    loose = [p for p in doc['panels'] if p['type'] != 'row']
    incidents = next(p for p in doc['panels'] if p['type'] == 'row' and p['title'].startswith('Incidencias'))
    front = [p for p in loose if p['type'] == 'stat' and p['title'] in wanted]
    pool = incidents.get('panels', [])
    # Si la fila está desplegada, sus contadores están sueltos en el panel.
    front += [p for p in pool + loose if p['title'] in wanted[4:] and p not in front]
    front.sort(key=lambda p: wanted.index(p['title']))
    for index, card in enumerate(front):
        place(card, index * 4, 0, 4, 4)
    counters = [p for p in loose + pool if p['type'] == 'stat' and p not in front
                and (p in pool or p['gridPos']['y'] < 14)]
    traffic, domains = find(doc, 'Tráfico'), find(doc, 'Dominios  /  Más')
    place(traffic, 0, 4, 14, 9)
    custom = traffic.setdefault('fieldConfig', {}).setdefault('defaults', {}).setdefault('custom', {})
    custom.update(drawStyle='bars', fillOpacity=80, lineWidth=0, stacking={'mode': 'normal'})
    traffic.update(title='Tráfico  /  Peticiones cada 5 min', interval='5m')
    for query in traffic['targets']:
        query['expr'] = query['expr'].replace('[1m]', '[5m]')
    place(domains, 14, 4, 10, 9)
    ranked(domains, 'Sin peticiones')
    rows = [p for p in doc['panels'] if p['type'] == 'row' and p is not incidents]
    others = [p for p in loose if p not in front and p not in counters and p not in (traffic, domains)]
    top = front + [traffic, domains]
    y = 13
    if recent:
        top.append(place(recent, 0, y, 24, 12))
        y += 12
    idle = ('En cola · Telegram', 'Nuevas', 'Resueltas', 'Nuevas · varios dominios')
    pool[:] = [p for p in pool if p['title'] not in idle]
    doc['panels'] = [p for p in doc['panels'] if p['type'] == 'row' or p['title'] not in idle]
    loose = [p for p in loose if p['title'] not in idle]
    counters = [p for p in counters if p['title'] not in idle]
    for index, card in enumerate(counters):
        place(card, index % 6 * 4, y + 1 + index // 6 * 4, 4, 4)
    panels = top + [row('Más contadores', y, counters)]
    y += 1
    rest = sorted(rows + others, key=lambda p: (p['gridPos']['y'], p['gridPos']['x']))
    for _, line in itertools.groupby(rest, key=lambda p: p['gridPos']['y']):
        line = list(line)  # los que iban en la misma fila siguen juntos
        for panel in line:
            panel['gridPos']['y'] = y
        y += max(panel['gridPos']['h'] for panel in line)
    result = panels + rows + others
    traffic_only(doc, result)
    domain_filter(doc, result)
    return result


# --- 07 · Cloudflare -------------------------------------------------------
LOKI = {'type': 'loki', 'uid': 'infra-loki'}
BLOCKS = ('{job="infra_waf"} | json | web=~`${dominio:raw}(:[0-9]+)?` | pais=~`${pais:raw}` '
          '| __error__=""')
# Los mismos sin elegir dominio ni país: para donde no hay selectores.
EVERY_BLOCK = BLOCKS.replace('${dominio:raw}', '.*').replace('${pais:raw}', '.*')


def loki(expr, legend=None, instant=True):
    item = {'datasource': LOKI, 'expr': expr, 'refId': 'A',
            'queryType': 'instant' if instant else 'range', 'instant': instant,
            'range': not instant}
    if legend:
        item['legendFormat'] = legend
    return item


def card(title, expr, color, description=''):
    return {'type': 'stat', 'title': title, 'description': description, 'datasource': LOKI,
            'targets': [loki(expr)], 'transformations': [],
            'options': {'reduceOptions': {'calcs': ['lastNotNull'], 'fields': '', 'values': False},
                        'colorMode': 'background', 'graphMode': 'none', 'justifyMode': 'center'},
            'fieldConfig': {'defaults': {'decimals': 0, 'noValue': '0',
                                         'color': {'mode': 'fixed', 'fixedColor': color}},
                            'overrides': []}}


def top_list(title, label, empty, color, extra='', links=()):
    defaults = {'displayName': '${__data.fields.%s}' % label, 'min': 0, 'decimals': 0,
                'noValue': empty, 'color': {'mode': 'fixed', 'fixedColor': color}}
    if links:
        defaults['links'] = list(links)
    return {'type': 'bargauge', 'title': title, 'datasource': LOKI,
            'targets': [loki(f'topk(8,sum by ({label}) (count_over_time({BLOCKS}{extra} '
                             '[$__range])))', '{{%s}}' % label)],
            'transformations': [{'id': 'labelsToFields', 'options': {}},
                                {'id': 'merge', 'options': {}},
                                {'id': 'sortBy', 'options': {
                                    'sort': [{'field': 'Value', 'desc': True}]}}],
            'options': {'orientation': 'horizontal', 'showUnfilled': True,
                        'reduceOptions': {'calcs': [], 'fields': '', 'values': True, 'limit': 8}},
            'fieldConfig': {'defaults': defaults, 'overrides': []}}


def browserleaks(value):
    return [{'title': 'Consultar IP en BrowserLeaks', 'targetBlank': True,
             'url': 'https://browserleaks.com/ip/' + value}]


def world(npm, title, expr):
    """El mapa por países del 05, con otra consulta."""
    panel = find(npm, 'Origen Cloudflare')
    if not panel:
        return None
    panel = json.loads(json.dumps(panel))
    panel.update(title=title, datasource=LOKI)
    for query in panel['targets']:
        query['expr'] = expr
        query['datasource'] = LOKI
    return panel


BROWSER = ('{{ if contains "compatible;" .agente }}'
           '{{ regexReplaceAll ".*compatible; ([^;/)]+).*" .agente "${1}" }}{{ else }}'
           '{{ if contains "Edg/" .agente }}Edge{{ else if contains "Firefox/" .agente }}Firefox'
           '{{ else if contains "Chrome/" .agente }}Chrome{{ else if contains "Safari/" .agente }}'
           'Safari{{ else }}{{ trunc 40 .agente }}{{ end }}'
           '{{ if contains "Windows" .agente }} · Windows'
           '{{ else if contains "Android" .agente }} · Android'
           '{{ else if contains "iPhone" .agente }} · iPhone'
           '{{ else if contains "Mac OS X" .agente }} · Mac'
           '{{ else if contains "Linux" .agente }} · Linux{{ end }}{{ end }}')


def browsers():
    """El mismo resumen para la tabla de detalle, con reglas de Grafana."""
    found = [(rf'.*{system}.*{browser}.*', f'{name} · {shown}')
             for system, shown in (('Windows', 'Windows'), ('Android', 'Android'),
                                   ('iPhone', 'iPhone'), ('Macintosh', 'Mac'), ('Linux', 'Linux'))
             for browser, name in (('Edg/', 'Edge'), ('Firefox/', 'Firefox'),
                                   ('Chrome/', 'Chrome'), ('Safari/', 'Safari'))]
    found.insert(0, (r'.*compatible; ([^;/)]+).*', '$1'))
    return [{'type': 'regex', 'options': {'pattern': pattern,
                                          'result': {'text': text, 'index': index}}}
            for index, (pattern, text) in enumerate(found)]


REASONS = dict(firewallCustom=('Regla propia', 'text'),
               firewallManaged=('Reglas gestionadas', 'text'),
               ratelimit=('Límite de peticiones', 'text'), country=('País', 'text'),
               bic=('Navegador dudoso', 'text'), sondeo=('Ruta sensible', 'text'),
               rechazo=('Rechazo de la web', 'text'))


def detail(cloudflare=True):
    panel = {'datasource': LOKI}
    last = {'ray': 'Ray ID'} if cloudflare else {'estado': 'Respuesta'}
    events_table(panel, 'Detalle  /  Qué se ha bloqueado y a quién', 'infra_waf', ['Time', 'regla', 'pais_cf'],
                 {'fecha': 'Hora', 'accion': 'Acción', 'ip': 'IP', 'pais': 'País', 'web': 'Dominio',
                  'metodo': 'Método', 'ruta': 'Ruta', 'fuente': 'Motivo', 'agente': 'Navegador', **last},
                 [column('Acción', cell=badge(), width=110, mappings=values(
                     block=('Bloqueado', 'dark-red'), managed_challenge=('Reto', 'orange'),
                     challenge=('Reto', 'orange'), jschallenge=('Reto', 'orange'),
                     respondida=('Respondido', 'dark-red'), rechazada=('Rechazado', 'blue'),
                     log=('Registrado', 'blue'))),
                  column('IP', width=270),
                  column('País', width=110, mappings=values(**{
                      code: (name, 'text') for code, name in COUNTRIES.items()})),
                  column('Dominio', width=220), column('Método', width=60),
                  column('Ruta', width=130),
                  column('Motivo', width=120, mappings=values(**REASONS)),
                  column('Navegador', width=150, mappings=browsers()),
                  column(*last.values(), width=140)],
                 '—')
    panel['targets'][0].update(datasource=LOKI, expr=BLOCKS, maxLines=500)
    address = next(o for o in panel['fieldConfig']['overrides'] if o['matcher']['options'] == 'IP')
    address['properties'].append({'id': 'links', 'value': browserleaks('${__value.raw}')})
    domain = next(o for o in panel['fieldConfig']['overrides']
                  if o['matcher']['options'] == 'Dominio')
    domain['properties'].append({'id': 'custom.width', 'value': 260})
    # Las columnas cortas, fijas: Ruta y Navegador se reparten lo que sobre.
    columns = {o['matcher']['options']: o for o in panel['fieldConfig']['overrides']}
    for name, width in (('Hora', 150), ('Acción', 120), ('IP', 280), ('País', 140), ('Método', 90),
                        ('Motivo', 130), (*last.values(), 150)):
        if name not in columns:
            panel['fieldConfig']['overrides'].append(column(name))
            columns[name] = panel['fieldConfig']['overrides'][-1]
        columns[name]['properties'].append({'id': 'custom.width', 'value': width})
    return panel


def let_through(visits, top):
    """Lo sospechoso que Cloudflare deja pasar y llega a las webs."""
    passed = f'{visits} | cf="1"'
    probes = f'{passed} | ruta=~`{SECRETS}`'
    refused = f'{passed} | estado=~"401|403|404|429"'
    suspicious = f'{passed} | ruta=~`{SECRETS}` or estado=~"401|403|404|429"'

    def count(selector):
        return f'sum(count_over_time({selector} [$__range])) or vector(0)'

    answered = card('Sondeos que respondieron', count(f'{probes} | estado=~"2.."'), 'dark-red',
                    'Rutas sensibles contestadas con éxito. Si no es 0, abre la ruta: una web de '
                    'una sola página puede contestar 200 a cualquier cosa.')
    answered['fieldConfig']['defaults'].update(
        color={'mode': 'thresholds'}, thresholds=steps((None, 'green'), (1, 'red')))
    cards = [
        card('Sondeos que han pasado', count(probes), 'orange',
             'Peticiones a .env, .git, copias o paneles de administración que Cloudflare no paró.'),
        answered,
        card('Rechazadas por tus webs', count(refused), 'blue',
             'Respuestas 401, 403, 404 o 429 a visitas que llegaron por Cloudflare.'),
        card('IP que han sondeado',
             f'count(sum by (ip) (count_over_time({probes} [$__range]))) or vector(0)', 'purple')]
    panels = [place(panel, index * 6, top, 6, 4) for index, panel in enumerate(cards)]

    for index, (title, label, empty, color) in enumerate((
            ('Rutas rechazadas o sondeadas  /  Qué han pedido', 'ruta', 'Nada', 'orange'),
            ('IP con más rechazos o sondeos', 'ip', 'Nadie', 'purple'))):
        panel = top_list(title, label, empty, color)
        panel['targets'] = [loki(f'topk(8,sum by ({label}) (count_over_time({suspicious} '
                                 '[$__range])))', '{{%s}}' % label)]
        if label == 'ip':
            panel['fieldConfig']['defaults']['links'] = browserleaks('${__data.fields.ip}')
        ranking(panel)
        panels.append(place(panel, index * 12, top + 4, 12, 10))

    table = {'datasource': LOKI}
    events_table(table, 'Rechazos y sondeos que han pasado  /  detalle', 'npm',
                 ['web_visible', 'peer', 'cf', 'bytes', 'duracion', 'ray', 'ua', 'so',
                  'http', 'tls', 'entrada', 'origen_estado', 'origen', 'cache', 'referer'],
                 {'Time': 'Hora', 'ip': 'IP', 'pais': 'País', 'web': 'Dominio', 'metodo': 'Método',
                  'ruta': 'Ruta', 'estado': 'Respuesta', 'agente': 'Navegador'},
                 [column('IP', width=270),
                  column('País', width=110, mappings=values(**{
                      code: (name, 'text') for code, name in COUNTRIES.items()})),
                  column('Respuesta', width=100, cell=badge(), thresholds=steps(
                      (None, 'red'), (300, 'blue'), (400, 'orange'), (500, 'red')))], '—')
    table['targets'][0].update(datasource=LOKI, expr=suspicious, maxLines=300)
    # Solo las columnas elegidas, vengan los campos que vengan en el registro.
    organized = table['transformations'][-1]['options']
    organized['includeByName'] = {name: True for name in
                                  ('Time', 'ip', 'pais', 'web', 'metodo', 'ruta', 'estado', 'agente')}
    table['transformations'] = [t for t in table['transformations'] if t['id'] != 'convertFieldType']
    table['transformations'][0]['options']['replace'] = False      # conserva la hora
    address = next(o for o in table['fieldConfig']['overrides'] if o['matcher']['options'] == 'IP')
    address['properties'].append({'id': 'links', 'value': browserleaks('${__value.raw}')})
    panels.append(place(table, 0, top + 14, 24, 11))
    return panels


def through_cloudflare(npm, top):
    """Visitas normales a las webs que llegan a través de Cloudflare."""
    visits = (f'{{job="npm"}} !~ `{PROBES}` | json | web=~{DOMAIN} | pais=~`${{pais:raw}}` '
              '| __error__=""')
    through = f'(sum(count_over_time({visits} | cf="1" [$__range])) or vector(0))'
    share = card('Parte del tráfico',
                 f'100 * {through} / sum(count_over_time({visits} [$__range]))', 'blue')
    share['fieldConfig']['defaults'].update(unit='percent', noValue='—')
    header = {'type': 'row', 'title': 'Lo que Cloudflare deja pasar  /  visitas y sondeos',
              'collapsed': False, 'panels': [], 'targets': []}
    panels = [place(header, 0, top, 24, 1),
              place(card('Visitas por Cloudflare', through, 'blue'), 0, top + 1, 6, 5),
              place(share, 0, top + 6, 6, 5)]
    origin = world(npm, 'Visitantes por país',
                   f'sum by (pais) (count_over_time({visits} | cf="1" | pais=~"[A-Z]{{2}}" '
                   '[$__range]))')
    if origin:
        # El mapa es muy ancho: sin centrarlo, Europa queda fuera por arriba.
        origin['options']['view'] = {'id': 'coords', 'lat': 36, 'lon': 0, 'zoom': 2}
        panels.append(place(origin, 6, top + 1, 18, 10))
    panels += let_through(visits, top + 11)
    log = find(npm, 'Diagnóstico  /  Últimos ciclos')
    if log:
        log = place(json.loads(json.dumps(log)), 0, top + 37, 24, 6)
        panels.append(place({'type': 'row', 'title': 'Diagnóstico de la recogida',
                             'collapsed': True, 'panels': [log], 'targets': []},
                            0, top + 36, 24, 1))
    return panels


SECRETS = r'(?i).*(\.env|\.git|\.aws|\.ssh|wp-login|wp-admin|xmlrpc|phpmyadmin|\.sql|backup).*'


def leader(title, label, empty, color, extra='', description=''):
    """Tarjeta con quién va en cabeza y cuántas veces."""
    panel = card(title, f'topk(1,sum by ({label}) (count_over_time({BLOCKS}{extra} [$__range])))',
                 color, description)
    panel['targets'][0]['legendFormat'] = '{{%s}}' % label
    panel['transformations'] = [{'id': 'labelsToFields', 'options': {}},
                                {'id': 'merge', 'options': {}}]
    panel['options'].update(textMode='value_and_name', justifyMode='center',
                            text={'titleSize': 18, 'valueSize': 34},
                            reduceOptions={'calcs': [], 'fields': '', 'values': True, 'limit': 1})
    panel['fieldConfig']['defaults'].update(noValue=empty, decimals=0,
                                            displayName='${__data.fields.%s}' % label)
    return panel


def highlights():
    secrets = card('Buscando secretos',
                   f'sum(count_over_time({BLOCKS} | ruta=~`{SECRETS}` [$__range])) or vector(0)',
                   'dark-red', 'Peticiones a .env, .git, copias o paneles de administración.')
    before = f'sum(count_over_time({BLOCKS} [24h] offset 24h))'
    change = card('Frente al día anterior',
                  f'100 * (sum(count_over_time({BLOCKS} [24h])) - {before}) / {before}', 'blue',
                  'Bloqueos de las últimas 24 horas comparados con las 24 anteriores.')
    change['fieldConfig']['defaults'].update(
        unit='percent', decimals=0, noValue='sin datos de ayer',
        color={'mode': 'thresholds'},
        thresholds=steps((None, 'green'), (0, 'blue'), (50, 'orange'), (200, 'red')))
    spelled = ''.join(f'{{{{ {"if" if i == 0 else "else if"} eq .pais "{code}" }}}}{name}'
                      for i, (code, name) in enumerate(COUNTRIES.items()))
    spelled += '{{ else }}{{ .pais }}{{ end }}'
    cards = [
        leader('País que más ataca', 'pais', 'Nadie', 'dark-blue', f' | label_format pais=`{spelled}`',
               description='País según DB-IP (como browserleaks). Ninguna base acierta siempre.'),
        leader('IP más insistente', 'ip', 'Aún sin IP', 'purple', ' | ip!=""'),
        leader('Dominio más atacado', 'web', 'Ninguno', 'red'),
        leader('Ruta más buscada', 'ruta', 'Aún sin rutas', 'orange', ' | ruta!=""'),
        secrets, change]
    return [place(panel, index * 4, 4, 4, 4) for index, panel in enumerate(cards)]


# Con Nginx se cuentan intentos: nadie los ha bloqueado, y el panel no puede dar a entender otra cosa.
WITHOUT_CLOUDFLARE = (
    ('07 · Cloudflare | Ataques bloqueados', '07 · Ataques | Intentos vistos en Nginx'),
    ('Qué se ha bloqueado y a quién', 'Qué se ha intentado y contra quién'),
    ('Solo cuenta los bloqueos que ya llegan con IP.', 'Direcciones que lo han intentado. Nadie las está bloqueando.'),
    ('"nota": "en el periodo"', '"nota": "nadie los bloquea"'), ('Recogida de Cloudflare', 'Recogida de Nginx'),
    ('Sin bloqueos', 'Sin intentos'), ('Bloqueos', 'Intentos'), ('bloqueos', 'intentos'))


def renamed(page):
    """La página de ataques de una casa sin Cloudflare."""
    text = json.dumps(page, ensure_ascii=False)
    for before, after in WITHOUT_CLOUDFLARE:
        for quote in (lambda t: t, lambda t: t.replace('"', '\\"')):      # suelto y dentro del código de un panel
            text = text.replace(quote(before), quote(after))
    return json.loads(text)


def cloudflare_dashboard(npm, cloudflare=True, proxy=True):
    every_row = f'count_over_time({BLOCKS} [$__range])'
    cards = [
        card('Bloqueos', f'sum({every_row}) or vector(0)', 'dark-red'),
        card('Última hora', f'sum(count_over_time({BLOCKS} [1h])) or vector(0)', 'orange'),
        card('IP distintas', f'count(sum by (ip) (count_over_time({BLOCKS} | ip!="" [$__range]))) '
             'or vector(0)', 'purple', 'Solo cuenta los bloqueos que ya llegan con IP.'),
        card('Países', f'count(sum by (pais) ({every_row})) or vector(0)', 'blue'),
        card('Dominios atacados', f'count(sum by (web) ({every_row})) or vector(0)', 'blue'),
        card('Recogida de Cloudflare',
             'sum(count_over_time({job="infra_guard"} |= `"cloudflare": "OK"` [10m])) or vector(0)',
             'red', 'Si no está en «Funciona», un cero de bloqueos no significa nada.'),
    ]
    cards[-1]['fieldConfig']['defaults'] = {
        'mappings': [{'type': 'value', 'options': {'0': {'text': 'Sin recogida', 'color': 'red'}}},
                     {'type': 'range', 'options': {'from': 1, 'to': 1e9, 'result': {
                         'text': 'Funciona', 'color': 'green'}}}]}
    if not cloudflare:
        cards[-1]['targets'][0]['expr'] = cards[-1]['targets'][0]['expr'].replace('cloudflare', 'ataques')
        cards[4] = card('Respondidos por tus webs', f'sum(count_over_time({BLOCKS} | accion="respondida" [$__range])) or vector(0)',
                        'dark-red', 'Intentos a los que tu web contestó con éxito. Si no es 0, abre la ruta: una web de '
                        'una sola página puede contestar 200 a cualquier cosa.')
        cards[4]['fieldConfig']['defaults'].update(color={'mode': 'thresholds'}, thresholds=steps((None, 'green'), (1, 'red')))
    for index, panel in enumerate(cards):
        place(panel, index * 4, 0, 4, 4)

    timeline = {'type': 'timeseries', 'title': 'Cuándo  /  Bloqueos por hora', 'datasource': LOKI,
                'interval': '1h', 'transformations': [],
                'targets': [loki(f'sum by (accion) (count_over_time({BLOCKS} [1h]))', '{{accion}}',
                                 instant=False)],
                'options': {'legend': {'showLegend': True, 'placement': 'bottom',
                                       'displayMode': 'list', 'calcs': ['sum']},
                            'tooltip': {'mode': 'multi'}},
                'fieldConfig': {'defaults': {'min': 0, 'decimals': 0, 'color': {
                    'mode': 'fixed', 'fixedColor': 'red'}, 'custom': {
                    'drawStyle': 'bars', 'fillOpacity': 85, 'lineWidth': 0,
                    'stacking': {'mode': 'normal'}}}, 'overrides': []}}
    timeline['fieldConfig']['overrides'] = [
        {'matcher': {'id': 'byName', 'options': action},
         'properties': [{'id': 'displayName', 'value': shown},
                        {'id': 'color', 'value': {'mode': 'fixed', 'fixedColor': color}}]}
        for action, shown, color in (
            ('block', 'Bloqueado', 'red'), ('managed_challenge', 'Reto gestionado', 'orange'),
            ('challenge', 'Reto', 'orange'), ('jschallenge', 'Reto JavaScript', 'yellow'),
            ('log', 'Registrado', 'blue'), ('respondida', 'La web respondió', 'red'),
            ('rechazada', 'La web lo rechazó', 'blue'))]
    place(timeline, 0, 8, 24, 7)

    domains = top_list('Dominios  /  Más atacados', 'web', 'Sin bloqueos', 'red', links=[
        {'title': 'Ver solo este dominio',
         'url': '/d/infra-cloudflare?${__url_time_range}&var-dominio=${__data.fields.web}'}])
    paths = top_list('Rutas  /  Qué buscan', 'ruta', 'Aún sin rutas', 'orange', ' | ruta!=""')
    addresses = top_list('IP  /  Más insistentes', 'ip', 'Aún sin IP', 'purple', ' | ip!=""',
                         browserleaks('${__data.fields.ip}'))
    reasons = top_list('Motivos  /  Qué regla actúa', 'fuente', 'Sin bloqueos', 'blue')
    agents = top_list('Navegadores  /  Con qué se presentan', 'navegador', 'Aún sin datos', 'blue',
                      f' | agente!="" | label_format navegador=`{BROWSER}`')
    place(domains, 0, 15, 8, 10)
    place(paths, 8, 15, 8, 10)
    place(addresses, 16, 15, 8, 10)
    origin = world(npm, 'Desde dónde  /  Bloqueos por país',
                   f'sum by (pais) (count_over_time({BLOCKS} [$__range]))')
    panels = cards + highlights() + [timeline, domains, paths, addresses]
    if origin:
        panels.append(place(origin, 0, 25, 12, 14))
    panels += [place(reasons, 12, 25, 12, 4), place(agents, 12, 29, 12, 10),
               place(detail(cloudflare), 0, 39, 24, 13)]
    if cloudflare and proxy:               # lo que deja pasar solo se ve en el registro de Nginx
        panels += through_cloudflare(npm, 52)
    for ident, panel in enumerate(every(panels), 1):
        panel['id'] = ident
        if panel['type'] == 'bargauge':
            ranking(panel)
    reasons_names = reasons['fieldConfig']['overrides'][0]['properties']
    reasons_names.append({'id': 'mappings', 'value': values(**REASONS)})

    query = 'label_values(probe_success, web)'
    countries = ','.join(f'{name} : {code}' for code, name in
                         sorted(COUNTRIES.items(), key=lambda item: item[1]))
    return {
        'uid': 'infra-cloudflare', 'title': '07 · Cloudflare | Ataques bloqueados', 'tags': [TAG],
        'schemaVersion': 39, 'graphTooltip': 1, 'refresh': '30s',
        'time': {'from': 'now-24h', 'to': 'now'}, 'panels': panels,
        'links': [{'type': 'link', 'title': title, 'url': '/d/' + uid, 'keepTime': True}
                  for uid, title in MENU],
        'templating': {'list': [
            {'name': 'dominio', 'label': 'Dominio', 'type': 'query', 'datasource': PROM,
             'definition': query, 'query': {'query': query, 'refId': 'dominio'}, 'refresh': 2,
             'includeAll': True, 'allValue': '.*', 'multi': False, 'allowCustomValue': True,
             'sort': 1, 'current': {'text': 'Todos', 'value': '$__all'}, 'options': []},
            {'name': 'pais', 'label': 'País', 'type': 'custom', 'query': countries,
             'includeAll': True, 'allValue': '.*', 'multi': False,
             'current': {'text': 'Todos', 'value': '$__all'}, 'options': []}]}}


# --- 08 · Agentes ----------------------------------------------------------

# El repaso es diario: 26 horas cubren el último sin sumar dos.
AGENT = '{job="infra_agente"} | json'
REVIEW = AGENT + ' | tipo="repaso"'
DEPENDENCY = AGENT + ' | tipo="dependencia"'
PROPOSAL = AGENT + ' | tipo="propuesta"'
CYCLE = AGENT + ' | tipo="ciclo"'        # en qué punto está cada propuesta
CODE = AGENT + ' | tipo="codigo"'        # integrado y sin desplegar
RUN = AGENT + ' | tipo="ejecucion"'
KEPT = '14d'                             # lo que guarda Loki
STAGES = {'1': ('Abierta', 'purple'), '2': ('Integrada', 'blue'),
          '3': ('Desplegada', 'green'), '4': ('Descartada', 'text')}
# Todo lo de un mismo repaso lleva la misma hora: con esto se descartan los anteriores.
LAST = f'max(max_over_time({REVIEW} | unwrap hora | __error__="" [26h]))'
# Un proyecto es el repositorio; la parte, la carpeta (vacía si solo tiene una).
BOT = ''          # usuario del bot de Telegram, para abrirlo desde la tabla
OWN = ''          # contenedores de tus proyectos; los pone la configuración al instalar
ACORTAR = []      # trozos que sobran en los nombres; los pone la configuración al instalar
_SHORT = ''.join(f' | replace "{piece}" ""' for piece in ACORTAR)
PROJECT = (' | label_format proyecto=`{{ .repo' + _SHORT + ' }}`, parte=`'
           '{{ if ne .carpeta "." }}{{ .carpeta' + _SHORT + ' }}{{ end }}`')
ORDER = (' | label_format orden=`{{ if eq .severidad "crítica" }}1{{ else if eq .severidad "alta" }}'
         '2{{ else if eq .severidad "media" }}3{{ else }}4{{ end }}`')
SEVERITIES = dict(zip(('crítica', 'alta', 'media', 'baja'),
                      (('Crítica', 'dark-red'), ('Alta', 'orange'), ('Media', 'yellow'),
                       ('Baja', 'blue'))))
ACTIONS = {'sin salto mayor': ('Actualizar', 'green'),
           'con salto mayor': ('Revisar antes', 'orange'),
           'sin arreglo': ('Sin versión corregida', 'text'),
           'cambiar a pypdf': ('Cambiar a pypdf', 'orange')}


def latest(field):
    return (f'last_over_time({REVIEW} | estado="ok"{PROJECT} | unwrap {field} | __error__="" '
            '[26h]) by (proyecto,parte)')


def current(selector, labels):
    """Una fila por cosa, solo las del último repaso."""
    return (f'max by ({labels}) (max_over_time({selector} | unwrap hora | __error__="" [26h])) '
            f'== on() group_left() {LAST}')


def figure(title, expr, color, description=''):
    panel = card(title, expr, color, description)
    panel['options']['colorMode'] = 'value'
    return panel


def wide(name, width, **props):
    item = column(name, **props)
    item['properties'].append({'id': 'custom.width', 'value': width})
    return item


def grid(title, exprs, names, order, overrides=(), sort=None, rank=None):
    """Tabla a partir de consultas: cada etiqueta es una columna."""
    targets = []
    for ref, expr in zip('ABCD', exprs):
        query = loki(expr)
        query.update(refId=ref, format='table')
        targets.append(query)
    options = {'cellHeight': 'sm', 'showHeader': True}
    if sort:
        options['sortBy'] = [{'displayName': sort[0], 'desc': sort[1]}]
    values_hidden = [k for k in ('Value', 'Value #A') if k not in names]
    ranked_by = []
    if rank:       # ordena por una etiqueta que luego no se enseña
        ranked_by = [{'id': 'sortBy', 'options': {'fields': {}, 'sort': [{'field': rank}]}}]
        values_hidden.append(rank)
    return {'type': 'table', 'title': title, 'datasource': LOKI, 'targets': targets,
            'transformations': [{'id': 'labelsToFields', 'options': {}},
                                {'id': 'merge', 'options': {}}] + ranked_by +
                               [organize(['Time'] + values_hidden,
                                         {key: names[key] for key in order})],
            'options': options,
            'fieldConfig': {'defaults': {'noValue': '—', 'custom': {'align': 'left'}},
                            'overrides': list(overrides)}}


def last(selector, field, by, window='26h'):
    return f'last_over_time({selector} | unwrap {field} | __error__="" [{window}]) by ({by})'


def per_project(field, when=''):
    inner = latest(field).replace('[26h]', f'[26h]{when}')
    return f'sum by (proyecto) ({inner})'


def github_column(name):
    """El enlace con texto corto: la dirección entera no cabe ni dice nada."""
    return column(name, links=[{'title': 'Abrir', 'url': '${__value.raw}', 'targetBlank': True}],
                  mappings=[{'type': 'regex', 'options': {
                      'pattern': 'https://.+', 'result': {'text': 'Ver en GitHub'}}}])


def waiting_for_you():
    where = ' | label_format telegram=`Abrir el bot`' if BOT else ''
    by = 'repo,url,que,telegram' if BOT else 'repo,url,que'
    open_ = last(CYCLE + ' | label_format que=`Propuesta por integrar`' + where, 'abierta', by)
    code = last(CODE + ' | label_format que=`Ya integrado, falta desplegar (no es una PR)`' + where, 'sin_desplegar', by)
    names = {'repo': 'Proyecto', 'que': 'Qué falta', 'Value #B': 'Commits', 'url': 'GitHub'}
    order = ['repo', 'que', 'Value #B', 'url']
    columns = [wide('Proyecto', 220), wide('Qué falta', 260), wide('Commits', 100),
               github_column('GitHub')]
    if BOT:     # Telegram no deja enlazar un mensaje concreto de un chat con un bot
        names['telegram'] = 'Telegram'
        order.append('telegram')
        columns.append(column('Telegram', links=[{'title': 'Abrir', 'url': f'https://t.me/{BOT}',
                                                  'targetBlank': True}]))
    panel = grid('Sin terminar  /  Propuestas y código sin desplegar', [open_ + ' > 0', code + ' > 0'],
                 names, order, columns)
    panel['description'] = 'Lo que solo cambia versiones entra solo a las 07:00 si pasa la prueba. Lo que necesita tu botón está arriba y en Telegram.'
    return panel


def by_project(title, field, color):
    panel = card(title, f'sum by (proyecto) ({latest(field)})', color)
    panel['transformations'] = [{'id': 'labelsToFields', 'options': {}},
                                {'id': 'merge', 'options': {}}]
    panel['options'].update(textMode='value_and_name', justifyMode='center', colorMode='value',
                            text={'titleSize': 16, 'valueSize': 30},
                            reduceOptions={'calcs': [], 'fields': '', 'values': True})
    panel['fieldConfig']['defaults']['displayName'] = '${__data.fields.proyecto}'
    return panel


def cycle_table():
    by = 'repo,url,titulo'
    panel = grid(
        'Ciclo de cada propuesta',
        [last(CYCLE, 'paso', by, KEPT), last(CYCLE, 'desde', by, KEPT) + ' * 1000'],
        {'repo': 'Proyecto', 'Value #A': 'Estado', 'Value #B': 'Desde', 'titulo': 'Propuesta',
         'url': 'Enlace'},
        ['repo', 'Value #A', 'Value #B', 'titulo', 'url'],
        [wide('Proyecto', 160),
         wide('Estado', 150, cell=badge(), mappings=[{'type': 'value', 'options': {
             key: {'text': text, 'color': color} for key, (text, color) in STAGES.items()}}]),
         wide('Desde', 180, unit='dateTimeAsIso'), wide('Propuesta', 360),
         github_column('Enlace')],
        ('Desde', True))
    return panel


def trend(title, field):
    inner = last(REVIEW + ' | estado="ok"' + PROJECT, field, 'proyecto,parte')
    query = loki(f'sum by (proyecto) ({inner})', '{{proyecto}}', instant=False)
    return {'type': 'timeseries', 'title': title, 'datasource': LOKI, 'targets': [query],
            'transformations': [], 'interval': '1h', 'timeFrom': KEPT,
            'options': {'legend': {'showLegend': True, 'placement': 'bottom',
                                   'displayMode': 'list'}, 'tooltip': {'mode': 'multi'}},
            'fieldConfig': {'defaults': {'min': 0, 'decimals': 0, 'custom': {
                'drawStyle': 'line', 'lineWidth': 3, 'fillOpacity': 35, 'showPoints': 'auto',
                'pointSize': 7, 'lineInterpolation': 'smooth', 'gradientMode': 'opacity'},
                'color': {'mode': 'palette-classic'}}, 'overrides': []}}


def health_table():
    newest = (f'max by (agente,motivo) (max_over_time({RUN} | unwrap hora | __error__="" [26h])) '
              f'== on(agente) group_left() max by (agente) (max_over_time({RUN} | unwrap hora '
              '| __error__="" [26h]))')
    panel = grid(
        'Salud de los agentes',
        [newest, last(RUN, 'duracion', 'agente'), last(RUN, 'llamadas_ia', 'agente'),
         last(RUN, 'fallos', 'agente')],
        {'agente': 'Agente', 'Value #A': 'Última ejecución', 'Value #B': 'Duración', 'Value #C': 'Llamadas a la IA',
         'Value #D': 'Fallos', 'motivo': 'Motivo del fallo'},
        ['agente', 'Value #A', 'Value #B', 'Value #C', 'Value #D', 'motivo'],
        [wide('Agente', 160), wide('Última ejecución', 180, unit='dateTimeFromNow'),
         wide('Duración', 140, unit='s'), wide('Llamadas a la IA', 150),
         wide('Fallos', 100, thresholds=steps((None, 'green'), (1, 'red')),
              cell={'type': 'color-text'})])
    panel['targets'][0]['expr'] = f'({newest}) * 1000'     # Grafana espera milisegundos
    panel['description'] = 'Repaso cada día a las 07:00; propuestas, a las 07:30.'
    return panel


def tile(panel, bands, unit=None):
    """Tarjeta de color entero: el color dice cómo está antes de leer la cifra."""
    panel['options'].update(colorMode='background', graphMode='none', justifyMode='center',
                            textMode=panel['options'].get('textMode', 'auto'))
    panel['fieldConfig']['defaults'].update(color={'mode': 'thresholds'}, thresholds=bands)
    return panel


def alarm(color):
    """Cero es verde; cualquier otra cosa, el color de su gravedad."""
    return steps((None, 'green'), (1, color))


def with_history(panel):
    panel['targets'] = [loki(panel['targets'][0]['expr'], instant=False)]
    panel.update(interval='1h', timeFrom=KEPT, hideTimeOverride=True)
    panel['options']['graphMode'] = 'area'
    return panel


def header(title, y):
    return place({'type': 'row', 'title': title, 'collapsed': False, 'panels': []}, 0, y, 24, 1)


def stage(title, step, color):
    counted = last(CYCLE, 'paso', 'repo,url', KEPT)
    panel = card(title, f'count({counted} == {step}) or vector(0)', color)
    return tile(panel, steps((None, GREY), (1, color)))


def by_severity(flawed):
    """Cuántas dependencias con fallos hay de cada gravedad en cada proyecto."""
    targets = []
    for ref, severity in zip('ABCD', SEVERITIES):
        unique = current(flawed + f' | severidad=`{severity}`' + PROJECT, 'proyecto,parte,nombre')
        query = loki(f'count by (proyecto) ({unique})')
        query.update(refId=ref, format='table')
        targets.append(query)
    names = {f'Value #{ref}': shown for ref, (shown, _) in zip('ABCD', SEVERITIES.values())}
    return {'type': 'barchart', 'title': 'Fallos por proyecto', 'datasource': LOKI,
            'targets': targets,
            'transformations': [{'id': 'labelsToFields', 'options': {}},
                                {'id': 'merge', 'options': {}},
                                organize(['Time'], dict(proyecto='Proyecto', **names))],
            'options': {'orientation': 'horizontal', 'stacking': 'normal', 'xField': 'Proyecto',
                        'showValue': 'never', 'barWidth': 0.7, 'tooltip': {'mode': 'multi'},
                        'legend': {'showLegend': True, 'placement': 'bottom',
                                   'displayMode': 'list'}},
            'fieldConfig': {'defaults': {'decimals': 0, 'custom': {'fillOpacity': 90,
                                                                   'lineWidth': 0}},
                            'overrides': [
                                {'matcher': {'id': 'byName', 'options': shown},
                                 'properties': [{'id': 'color', 'value': {
                                     'mode': 'fixed', 'fixedColor': color}}]}
                                for shown, color in SEVERITIES.values()]}}


def severity_ring(flawed):
    slices = []
    for ref, severity in zip('ABCD', SEVERITIES):
        unique = current(flawed + f' | severidad=`{severity}`', 'repo,carpeta,nombre')
        query = loki(f'count({unique})', severity)
        query['refId'] = ref
        slices.append(query)
    return {'type': 'piechart', 'title': 'Gravedad', 'datasource': LOKI, 'targets': slices,
            'transformations': [],
            'options': {'pieType': 'donut', 'displayLabels': ['value'],
                        'reduceOptions': {'calcs': ['lastNotNull'], 'fields': '', 'values': False},
                        'legend': {'showLegend': True, 'placement': 'bottom',
                                   'displayMode': 'list'}},
            'fieldConfig': {'defaults': {'decimals': 0, 'noValue': '—'}, 'overrides': [
                {'matcher': {'id': 'byFrameRefID', 'options': ref},
                 'properties': [{'id': 'displayName', 'value': shown},
                                {'id': 'color', 'value': {'mode': 'fixed', 'fixedColor': color}}]}
                for ref, (shown, color) in zip('ABCD', SEVERITIES.values())]}}


def fixable_gauge(fixable, flawed):
    total = f'count({current(flawed, "repo,carpeta,nombre")})'
    panel = card('Se arreglan solas', f'100 * ({fixable}) / {total}', 'green',
                 'Parte de los fallos que se corrigen sin cambiar de versión mayor.')
    panel.update(type='gauge')
    panel['options'] = {'reduceOptions': {'calcs': ['lastNotNull'], 'fields': '', 'values': False},
                        'showThresholdMarkers': True, 'showThresholdLabels': False}
    panel['fieldConfig']['defaults'] = {
        'unit': 'percent', 'min': 0, 'max': 100, 'decimals': 0, 'noValue': '—',
        'color': {'mode': 'thresholds'},
        'thresholds': steps((None, 'red'), (50, 'orange'), (80, 'green'))}
    return panel


def exposed(flawed):
    """Las dependencias que más veces aparecen con fallos, entre todos los proyectos."""
    unique = current(flawed + PROJECT, 'proyecto,parte,nombre')
    query = loki(f'topk(8, count by (nombre) ({unique}))')
    query.update(format='table')
    return {'type': 'barchart', 'title': 'Las que más fallan', 'datasource': LOKI,
            'targets': [query],
            'transformations': [{'id': 'labelsToFields', 'options': {}},
                                {'id': 'merge', 'options': {}},
                                organize(['Time'], {'nombre': 'Dependencia', 'Value': 'Veces',
                                                    'Value #A': 'Veces'}),
                                {'id': 'sortBy', 'options': {
                                    'sort': [{'field': 'Veces', 'desc': True}]}}],
            'options': {'orientation': 'horizontal', 'xField': 'Dependencia', 'showValue': 'always',
                        'barWidth': 0.7, 'legend': {'showLegend': False}},
            'fieldConfig': {'defaults': {'decimals': 0, 'color': {'mode': 'continuous-YlRd'},
                                         'custom': {'fillOpacity': 90, 'lineWidth': 0,
                                                    'gradientMode': 'scheme'}},
                            'overrides': []}}


def beyond_code(own):
    """Lo que los agentes no tocan: el mismo reparto que el panel 06, para que el 0 no engañe."""
    serious = 'prioridad=~"critica|alta"'
    third = 'Paquetes del CT|Programas a mano' + (f'|{own}' if own else '')
    kinds = [
        ('Sin corrección publicada', 'corregible="no"', 'gray'),
        ('Parche del sistema', 'corregible="si",objetivo="Paquetes del CT"', 'green'),
        ('Imagen propia', f'corregible="si",objetivo=~"{own or "^$"}"', 'orange'),
        ('Imagen de terceros', f'corregible="si",objetivo!~"{third}"', 'purple'),
        ('Programas a mano', 'corregible="si",objetivo="Programas a mano"', 'yellow')]
    targets = [{'datasource': PROM, 'refId': chr(65 + i), 'instant': True, 'range': False,
                'legendFormat': name, 'expr': f'sum(infra_cve_total{{{extra},{serious}}}) or vector(0)'}
               for i, (name, extra, _) in enumerate(kinds)]
    overrides = [{'matcher': {'id': 'byName', 'options': name},
                  'properties': [{'id': 'color', 'value': {'mode': 'fixed', 'fixedColor': color}}]}
                 for name, _, color in kinds]
    return {'type': 'stat', 'title': 'Fuera de tu código', 'datasource': PROM,
            'description': ('Críticos y altos que no están en tus dependencias, sino en las imágenes y '
                            'los sistemas. Los agentes arreglan las dependencias; esto lo cierran los '
                            'parches, el despliegue o la actualización de la imagen. Detalle en el panel 06.'),
            'links': [{'title': 'Abrir el panel 06 · Seguridad', 'url': '/d/infra-seguridad',
                       'keepTime': True}],
            'targets': targets,
            'options': {'colorMode': 'background', 'graphMode': 'none', 'textMode': 'value_and_name',
                        'justifyMode': 'center', 'orientation': 'auto', 'wideLayout': False,
                        'reduceOptions': {'calcs': ['lastNotNull']}},
            'fieldConfig': {'defaults': {'decimals': 0,
                                         'color': {'mode': 'fixed', 'fixedColor': 'blue'}},
                            'overrides': overrides}}


def waiting_expr():
    """Cuántas propuestas y despliegues esperan tu botón."""
    return (f'(count({last(CYCLE, "abierta", "repo,url")} > 0) or vector(0)) + '
            f'(count({last(CODE, "sin_desplegar", "repo")} > 0) or vector(0))')


def agents_dashboard():
    total = lambda field: f'sum({latest(field)}) or vector(0)'
    flawed = DEPENDENCY + ' | severidad!=""'
    fixable = lambda condition: (f'count({current(flawed + condition, "repo,carpeta,nombre")}) '
                                 'or vector(0)')
    pending = waiting_expr()
    fixed_by_updating = fixable(' | arreglo="sin salto mayor"')
    cards = [
        figure('Último repaso', f'sum(count_over_time({REVIEW} [26h])) or vector(0)', 'green',
               'Si pone «Sin repaso», el resto de cifras no significan nada.'),
        tile(figure('Sin terminar', pending, 'purple',
                    'PR abiertas y código ya integrado sin desplegar. Lo que necesita tu botón se cuenta arriba.'), alarm('purple')),
        with_history(tile(figure('Críticas', total('criticos'), 'red'), alarm('dark-red'))),
        with_history(tile(figure('Altas', total('altos'), 'orange'), alarm('orange'))),
        tile(figure('Basta actualizar', fixed_by_updating, 'blue',
                    'Dependencias con fallos que se corrigen sin cambiar de versión mayor.'),
             steps((None, 'blue'))),
        tile(figure('Agentes con fallos',
                    f'sum({last(RUN, "fallos", "agente")}) or vector(0)', 'orange'), alarm('red')),
    ]
    cards[0]['options']['colorMode'] = 'background'
    cards[0]['fieldConfig']['defaults'] = {
        'color': {'mode': 'thresholds'}, 'thresholds': steps((None, 'red'), (1, 'green')),
        'mappings': [{'type': 'value', 'options': {'0': {'text': 'Sin repaso'}}},
                     {'type': 'range', 'options': {'from': 1, 'to': 1e9,
                                                   'result': {'text': 'Al día'}}}]}
    for index, panel in enumerate(cards):
        place(panel, index * 4, 0, 4, 5)

    bar = {'type': 'gauge', 'mode': 'basic', 'valueDisplayMode': 'text'}
    projects = grid(
        'Estado por proyecto',
        [per_project('criticos'), per_project('altos'), per_project('mayores'),
         per_project('criticos') + ' - ' + per_project('criticos', ' offset 7d')],
        {'proyecto': 'Proyecto', 'Value #A': 'Críticas', 'Value #B': 'Altas',
         'Value #C': 'Salto mayor', 'Value #D': 'Críticas: cambio en 7 días'},
        ['proyecto', 'Value #A', 'Value #B', 'Value #C', 'Value #D'],
        [column('Proyecto', width=170)] + [
            column(name, width=100, thresholds=steps((None, GREY), (1, color)), min=0, cell=bar)
            for name, color in (('Críticas', 'red'), ('Altas', 'orange'),
                                ('Salto mayor', 'purple'))]
        + [column('Críticas: cambio en 7 días', width=200,
                  thresholds=steps((None, 'green'), (0, GREY), (1, 'red')),
                  cell={'type': 'color-text'})],
        ('Críticas', True))

    first = grid(
        'Qué hacer primero  /  Dependencias con fallos conocidos',
        [current(flawed + PROJECT + ORDER,
                 'orden,severidad,proyecto,parte,nombre,actual,ultima,arreglo')],
        {'orden': 'Orden', 'severidad': 'Severidad', 'proyecto': 'Proyecto',
         'parte': 'Parte', 'nombre': 'Dependencia', 'actual': 'Instalada',
         'ultima': 'Última publicada', 'arreglo': 'Qué hacer'},
        ['orden', 'severidad', 'proyecto', 'parte', 'nombre', 'actual', 'ultima', 'arreglo'],
        [wide('Severidad', 120, cell=badge(), mappings=values(**SEVERITIES)),
         wide('Proyecto', 130), wide('Parte', 300),
         column('Instalada', thresholds=steps((None, GREY)), cell={'type': 'color-text'}),
         wide('Qué hacer', 180, cell={'type': 'color-text'}, mappings=values(**ACTIONS))],
        rank='orden')
    first['description'] = ('«—» en Última publicada: no la pides tú, la arrastra otra '
                            'dependencia.')

    missed = grid(
        'No revisado  /  y por qué',
        [current(REVIEW + ' | estado="fallo"' + PROJECT, 'proyecto,parte,motivo')],
        {'proyecto': 'Proyecto', 'parte': 'Parte', 'motivo': 'Motivo'},
        ['proyecto', 'parte', 'motivo'], [wide('Proyecto', 160), wide('Parte', 160)])

    every_one = grid(
        'Dependencias pendientes',
        [current(DEPENDENCY + PROJECT, 'proyecto,parte,nombre,actual,compatible,ultima,salto')],
        {'proyecto': 'Proyecto', 'parte': 'Parte', 'nombre': 'Dependencia', 'actual': 'Instalada',
         'compatible': 'Compatible', 'ultima': 'Última publicada', 'salto': 'Salto'},
        ['proyecto', 'parte', 'nombre', 'actual', 'compatible', 'ultima', 'salto'],
        [wide('Proyecto', 130), wide('Parte', 300),
         column('Salto', cell=badge(), width=110, mappings=values(
             mayor=('Mayor', 'purple'), menor=('Menor', 'blue'), parche=('Parche', 'green')))],
        ('Proyecto', False))

    proposals = grid(
        'Propuestas del agente  /  Qué arregló y qué no',
        [f'max by (repo,estado,url,motivo,arreglados,sin_arreglar) (max_over_time({PROPOSAL} | unwrap hora | '
         f'__error__="" [26h])) == on(repo) group_left() max by (repo) '
         f'(max_over_time({PROPOSAL} | unwrap hora | __error__="" [26h]))'],
        {'repo': 'Repositorio', 'estado': 'Resultado', 'arreglados': 'Arregló',
         'sin_arreglar': 'No pudo', 'url': 'Pull request', 'motivo': 'Motivo'},
        ['repo', 'estado', 'arreglados', 'sin_arreglar', 'url', 'motivo'],
        [wide('Repositorio', 180), wide('Resultado', 150, cell=badge(), mappings=values(
            pr=('PR abierto', 'purple'), pendiente=('Esperándote', 'orange'),
            nada=('Sin novedades', 'green'), fallo=('No se pudo', 'dark-red'),
            integrado=('Integrado', 'blue'), desplegado=('Desplegado', 'green'))),
         github_column('Pull request')])

    impact = grid(
        '¿Te afecta?  /  Fallos que no se arreglan subiendo la versión',
        [f'max by (repo,nombre,severidad,resultado,donde,razon) (max_over_time({AGENT} | '
         'tipo="afecta" | unwrap hora | __error__="" [26h])) == on(repo) group_left() max by (repo) '
         f'(max_over_time({AGENT} | tipo="afecta" | unwrap hora | __error__="" [26h]))'],
        {'repo': 'Repositorio', 'nombre': 'Dependencia', 'severidad': 'Gravedad',
         'resultado': 'Según la IA', 'donde': 'Dónde', 'razon': 'Motivo'},
        ['repo', 'nombre', 'severidad', 'resultado', 'donde', 'razon'],
        [wide('Repositorio', 180), wide('Dependencia', 160), wide('Gravedad', 110),
         column('Según la IA', cell=badge(), width=150, mappings=values(**{
             'te afecta': ('Te afecta', 'red'), 'no lo parece': ('No lo parece', 'green'),
             'no se puede saber': ('No se puede saber', 'orange')})),
         wide('Dónde', 220)])

    figures = [place(tile(by_project(title, field, color), bands), index * 8, 10, 8, 5)
               for index, (title, field, color, bands) in enumerate((
                   ('Críticas por repo', 'criticos', 'red', alarm('dark-red')),
                   ('Altas por repo', 'altos', 'orange', alarm('orange')),
                   ('Pendientes por repo', 'pendientes', 'blue', steps((None, 'blue')))))]
    compared = [place(by_severity(flawed), 0, 15, 10, 9),
                place(severity_ring(flawed), 10, 15, 7, 9),
                place(fixable_gauge(fixed_by_updating.replace(' or vector(0)', ''), flawed),
                      17, 15, 7, 9)]
    place(projects, 0, 24, 14, 8)
    repeated = place(exposed(flawed), 14, 24, 10, 8)
    waiting = place(waiting_for_you(), 0, 5, 24, 4)
    stages = [place(stage(title, step, color), index * 6, 33, 6, 4)
              for index, (title, step, color) in enumerate((
                  ('Abiertas', 1, 'purple'), ('Integradas', 2, 'blue'),
                  ('Desplegadas', 3, 'green'), ('Descartadas', 4, 'orange')))]
    cycle = place(cycle_table(), 0, 37, 24, 6)
    place(proposals, 0, 43, 24, 5)
    trends = [place(trend('Evolución  /  Críticas', 'criticos'), 0, 49, 12, 8),
              place(trend('Evolución  /  Pendientes', 'pendientes'), 12, 49, 12, 8)]
    health = place(health_table(), 0, 57, 24, 5)
    place(first, 0, 63, 24, 14)
    place(missed, 0, 77, 24, 5)
    place(impact, 0, 82, 24, 8)
    beyond = place(beyond_code(OWN), 0, 91, 24, 5)
    folded = row('Todas las dependencias pendientes', 96, [place(every_one, 0, 97, 24, 16)])
    panels = (cards + [waiting, header('Proyectos', 9)] + figures + compared
              + [projects, repeated, header('Cambios propuestos', 32)] + stages + [cycle, proposals]
              + [header('Evolución y agentes', 48)] + trends + [health]
              + [header('Detalle', 62), first, missed, impact, header('Imágenes y sistemas', 90),
                 beyond, folded])
    taller(panels, (('Sin terminar  /  ', 8), ('Ciclo de cada', 10), ('Propuestas del', 9),
                    ('Salud de los agentes', 7)))
    for ident, panel in enumerate(every(panels), 1):
        panel['id'] = ident
    return {'uid': 'infra-agentes', 'title': '08 · Agentes | Dependencias', 'tags': [TAG],
            'schemaVersion': 39, 'graphTooltip': 1, 'refresh': '30s',
            'time': {'from': 'now-26h', 'to': 'now'}, 'panels': panels,
            'links': [{'type': 'link', 'title': title, 'url': '/d/' + uid, 'keepTime': True}
                      for uid, title in MENU],
            'templating': {'list': []}}


# --- 06 · Tablas -----------------------------------------------------------

def badge():
    return {'type': 'color-background', 'mode': 'basic'}


def labelled(expr, new, source, pattern, group='$1'):
    return f'label_replace({expr}, "{new}", "{group}", "{source}", "{pattern}")'


def restyle(panel, hidden, names, overrides, sort, desc=True):
    panel['transformations'] = [t for t in panel['transformations'] if t['id'] != 'organize']
    panel['transformations'].append(organize(hidden, names))
    panel['fieldConfig']['overrides'] = overrides
    panel['options'].update(cellHeight='md', sortBy=[{'displayName': sort, 'desc': desc}])


INTERNAL = ['Time', '__name__', 'equipo', 'instance', 'job', 'nombre']


def findings_table(panel):
    for query in panel['targets']:
        query['expr'] = labelled(query['expr'], 'fuente', 'fuente', 'Trivy / (.*)')
    levels = next(o for o in panel['fieldConfig']['overrides'] if o['matcher']['options'] == 'Severidad')
    mappings = next(p['value'] for p in levels['properties'] if p['id'] == 'mappings')
    link = next(o for o in panel['fieldConfig']['overrides'] if o['matcher']['options'] == 'CVE')
    restyle(panel, ['Time', 'equipo', 'instance', 'job', 'prioridad', '__name__'],
            {'Value': 'Severidad', 'paquete': 'Paquete', 'version': 'Instalada',
             'corregida': 'Corregida en', 'maquina': 'Equipo', 'fuente': 'Dónde', 'cve': 'CVE'},
            [column('Severidad', mappings=mappings, cell=badge(), width=110), link,
             column('Instalada', thresholds=steps((None, GREY)), cell={'type': 'color-text'}),
             column('Corregida en', thresholds=steps((None, 'green')), cell={'type': 'color-text'})],
            'Severidad')


def results_table(panel):
    queries = {q['refId']: q['expr'] for q in panel['targets']}
    fixed = f"(({queries['A']}) + ({queries['C']})) - (({queries['B']}) + ({queries['D']}))"
    panel['targets'] = [q for q in panel['targets'] if q['refId'] != 'E']
    panel['targets'].append(target(fixed, 'E', table=True))
    solved = [{'type': 'value', 'options': {'0': {'text': 'sin cambios', 'color': 'transparent'}}}]
    today = {'type': 'gauge', 'mode': 'basic', 'valueDisplayMode': 'text'}
    missing = []
    for name, color in (('Críticos hoy', 'red'), ('Altos hoy', 'orange')):
        cell = column(name, thresholds=steps((None, GREY), (1, color)),
                      cell=today if name == 'Altos hoy' else {'type': 'color-text'}, width=150)
        cell['properties'].append({'id': 'noValue', 'value': 'sin analizar'})
        if name == 'Altos hoy':
            cell['properties'].append({'id': 'min', 'value': 0})
        missing.append(cell)
    previous = [column(name, thresholds=steps((None, GREY)), cell={'type': 'color-text'})
                for name in ('Críticos antes', 'Altos antes')]
    restyle(panel, ['Time', 'equipo'],
            {'maquina': 'Equipo', 'objetivo': 'Contenedor o sistema', 'Value #E': 'Resueltos',
             'Value #A': 'Críticos antes', 'Value #B': 'Críticos hoy',
             'Value #C': 'Altos antes', 'Value #D': 'Altos hoy'},
            [column('Resueltos', mappings=solved, thresholds=steps((None, 'transparent'), (1, 'green')),
                    cell=badge(), width=120)] + missing + previous, 'Resueltos')


def changes_table(panel):
    for query in panel['targets']:
        expr = labelled(query['expr'], 'antes', 'version', '(.*) → (.*)')
        expr = labelled(expr, 'ahora', 'version', '(.*) → (.*)', '$2')
        expr = labelled(expr, 'donde', 'dependencia', '(.*) · (.*)')
        query['expr'] = labelled(expr, 'que', 'dependencia', '(.*) · (.*)', '$2')
    restyle(panel, INTERNAL + ['Value', 'version', 'dependencia'],
            {'declarada': 'Fecha', 'maquina': 'Equipo', 'que': 'Paquete', 'donde': 'Dónde',
             'antes': 'Antes', 'ahora': 'Ahora'},
            [column('Antes', thresholds=steps((None, GREY)), cell={'type': 'color-text'}),
             column('Ahora', thresholds=steps((None, 'green')), cell={'type': 'color-text'})],
            'Fecha')


def patches_table(panel):
    states = [('^Actualizado$', '✔ Actualizado', 'green'),
              ('^Actualizado y reiniciado$', '↻ Actualizado y reiniciado', 'blue'),
              ('^Deshecho.*', '↶ $0', 'orange'), ('^Sin .*', '⏸ $0', 'yellow'),
              ('^REVISAR.*', '✖ $0', 'red')]
    mappings = [{'type': 'regex', 'options': {'pattern': pattern,
                                              'result': {'text': text, 'color': color, 'index': i}}}
                for i, (pattern, text, color) in enumerate(states)]
    restyle(panel, INTERNAL + ['Value'],
            {'declarada': 'Fecha', 'maquina': 'Equipo', 'dependencia': 'Resultado',
             'version': 'Paquetes'},
            [column('Resultado', mappings=mappings, cell=badge(), width=320)], 'Fecha')


def versions_table(panel):
    """Cada paquete instalado con los CVE que arrastra; lo peor, arriba."""
    keys = 'equipo,nombre,dependencia'
    listed = 'infra_aplicacion{nombre!~"Cambio|Parches|Sin vigilar",equipo=~"$equipo"}'

    def found(level):
        notice = f'infra_aviso{{equipo=~"$equipo",prioridad="{level}"}}'
        notice = labelled(notice, 'dependencia', 'paquete', '([^ ]+).*')
        return f'count by({keys}) ({labelled(notice, "nombre", "fuente", "Trivy / (.*)")})'

    state = (f'(({listed} * 0 + 3) and on({keys}) {found("critica")}) or '
             f'(({listed} * 0 + 2) and on({keys}) {found("alta")}) or ({listed} * 0 + 1)')
    panel['targets'] = [target(named(state), 'A', table=True)]
    panel['targets'] += [target(named(f'{found(level)} and on({keys}) {listed}'), ref, table=True)
                         for ref, level in (('B', 'critica'), ('C', 'alta'))]
    states = [{'type': 'value', 'options': {
        '1': {'text': '✔ Sin avisos', 'color': 'transparent', 'index': 0},
        '2': {'text': '● Altos', 'color': 'orange', 'index': 1},
        '3': {'text': '● Crítico', 'color': 'dark-red', 'index': 2}}}]
    counters = []
    for name, color in (('Críticos', 'red'), ('Altos', 'orange')):
        counters.append(column(name, thresholds=steps((None, GREY), (1, color)), min=0,
                               cell={'type': 'gauge', 'mode': 'basic', 'valueDisplayMode': 'text'},
                               width=160))
    panel['transformations'] = [{'id': 'merge', 'options': {}}]
    restyle(panel, ['Time', '__name__', 'equipo', 'instance', 'job'],
            {'Value #A': 'Estado', 'maquina': 'Equipo', 'dependencia': 'Paquete',
             'version': 'Instalada', 'Value #B': 'Críticos', 'Value #C': 'Altos',
             'declarada': 'Disponible en APT', 'nombre': 'Dónde'},
            [column('Estado', mappings=states, cell=badge(), width=130)] + counters +
            [column('Disponible en APT', thresholds=steps((None, GREY)), cell={'type': 'color-text'})],
            'Críticos')
    panel['fieldConfig'].setdefault('defaults', {})['noValue'] = '—'
    panel['gridPos'] = dict(panel.get('gridPos') or {'x': 0, 'y': 0, 'w': 24}, h=18)
    panel['description'] = ('Cruza cada paquete listado con los CVE enviados '
                            '(máximo 200 paquetes y 300 avisos por equipo).')


def security_tables(doc):
    for title, style in (('Qué hacer primero', findings_table), ('Todos los avisos', findings_table),
                         ('Resultado de actualizar', results_table),
                         ('Qué se ha actualizado', changes_table),
                         ('Parches automáticos', patches_table),
                         ('Aplicaciones y dependencias', versions_table)):
        panel = find(doc, title)
        if panel:
            style(panel)
    return doc['panels']


# --- Común -----------------------------------------------------------------

LAYOUTS = {'infra-seguridad': security_tables, 'infra-inicio': summary, 'infra-servicios': teams, 'infra-pve': node, 'infra-npm': proxy}


def shift_below(doc, panel, rows):
    for other in doc['panels']:
        if other is not panel and other['gridPos']['y'] > panel['gridPos']['y']:
            other['gridPos']['y'] += rows


def fit_rankings(doc):
    """Cada ranking tan alto como sus filas, sin barra de desplazamiento."""
    needed = {}
    for panel in every(doc['panels']):
        if panel['type'] != 'bargauge':
            continue
        query = (panel.get('targets') or [{}])[0]
        top = re.match(r'\s*topk\(\s*(\d+)', query.get('expr', ''))
        rows = 8 if query.get('legendFormat') == '{{maquina}}' else int(top.group(1)) if top else 0
        height = (36 * rows + 66 + 37) // 38          # píxeles por fila y por unidad de rejilla
        if rows and height > panel['gridPos']['h']:
            needed[id(panel)] = height
    everything = list(every(doc['panels']))
    for row in sorted({p['gridPos']['y'] for p in everything if id(p) in needed}, reverse=True):
        peers = [p for p in everything if p['gridPos']['y'] == row]
        before = max(p['gridPos']['h'] for p in peers)
        after = max([before] + [needed[id(p)] for p in peers if id(p) in needed])
        for panel in peers:
            if panel['gridPos']['h'] == before or id(panel) in needed:
                panel['gridPos']['h'] = after
        for other in everything:
            if other['gridPos']['y'] > row:
                other['gridPos']['y'] += after - before


def tune(doc):
    fit_rankings(doc)
    pending = find(doc, 'Qué atender ahora')
    if doc['uid'] == 'infra-inicio':
        if pending:
            shift_below(doc, pending, 7 - pending['gridPos']['h'])
            pending['gridPos']['h'] = 7
            config = pending.setdefault('fieldConfig', {})
            config.setdefault('defaults', {})['noValue'] = 'Nada que atender'
            # Las casillas sueltas sin dato siguen con un guion, no con ese texto.
            config.setdefault('overrides', []).append(
                {'matcher': {'id': 'byRegexp', 'options': '/.*/'},
                 'properties': [{'id': 'noValue', 'value': '—'}]})
        # Una web retirada deja de contar: solo las que se vigilan ahora.
        now = find(doc, 'Disponibilidad · 24 h')
        if now:
            for query in now['targets']:
                query['expr'] = ('avg(100 * (avg_over_time(probe_success[24h]) '
                                 'and on(web) probe_success))')
        history = find(doc, 'Disponibilidad por web')
        if history:
            for query in history['targets']:
                query['expr'] = 'min by(web) (probe_success and on(web) probe_success @ end())'
    directory = find(doc, 'Directorio')
    if doc['uid'] == 'infra-servicios' and directory:
        shift_below(doc, directory, 1)
        directory['gridPos']['h'] += 1
    machines = find(doc, 'Contenedores y máquinas virtuales')
    if doc['uid'] == 'infra-pve' and machines:
        # En las VM, Proxmox cuenta como usada toda la memoria asignada: no es una alarma.
        for query in machines['targets']:
            if 'infra_pve_maxmem' in query['expr']:
                query['expr'] = query['expr'].replace('(lxc|qemu)/', 'lxc/')
    components = find(doc, 'Por contenedor')
    if doc['uid'] == 'infra-seguridad' and components:
        # Ancho fijo: con un mínimo, Grafana empuja la última columna fuera de la tabla.
        overrides = components['fieldConfig'].setdefault('overrides', [])
        overrides[:] = [o for o in overrides
                        if o['matcher'].get('options') != 'Contenedor o sistema']
        overrides.append({'matcher': {'id': 'byName', 'options': 'Contenedor o sistema'},
                          'properties': [{'id': 'custom.width', 'value': 300}]})


def link_containers(doc):
    """En el 06, pinchar un contenedor enseña sus avisos."""
    notices = find(doc, 'Todos los avisos')
    for start, level in (('Críticos por contenedor', 'critica'), ('Altos por contenedor', 'alta')):
        panel = find(doc, start)
        if not notices or not panel:
            continue
        query = panel['targets'][0]
        # Como tabla, para conservar de qué equipo y contenedor es cada fila.
        query['expr'] = query['expr'].replace('sum by(destino)', 'sum by(destino,equipo,objetivo)')
        query['format'] = 'table'
        panel['transformations'] = [t for t in panel['transformations'] if t['id'] != 'seriesToRows']
        url = (f'/d/infra-seguridad?viewPanel={notices["id"]}&var-equipo=${{__data.fields.equipo}}'
               '&var-objetivo=${__data.fields.objetivo:percentencode}'
               f'&var-severidad={level}&var-correccion=.*&${{__url_time_range}}')
        name = panel['fieldConfig']['overrides'][0]
        name['matcher']['options'] = 'destino'
        name['properties'].append({'id': 'links', 'value': [
            {'title': 'Ver los avisos de este contenedor', 'url': url}]})
        for hidden in ('equipo', 'objetivo'):
            panel['fieldConfig']['overrides'].append(
                {'matcher': {'id': 'byName', 'options': hidden},
                 'properties': [{'id': 'custom.hidden', 'value': True}]})


def link_detail(doc):
    """Las tarjetas de «Qué importa primero» abren el detalle con el número que tenga ahora."""
    detail = find(doc, 'Detalle de qué importa primero')
    if detail:
        text = re.sub(r'viewPanel=\d+(&var-tipo=)', lambda m: f'viewPanel={detail["id"]}{m.group(1)}',
                      json.dumps(doc))
        doc.update(json.loads(text))


def redesign(doc):
    if TAG in doc.get('tags', []):
        raise ValueError('El rediseño ya está instalado. Usa «revertir» antes de reinstalar.')
    doc['panels'] = LAYOUTS[doc['uid']](doc)
    tune(doc)
    for panel in every(doc['panels']):
        if panel['type'] == 'bargauge':
            ranking(panel)
    for ident, panel in enumerate(every(doc['panels']), 1):
        panel['id'] = ident
    if doc['uid'] == 'infra-seguridad':
        link_containers(doc)
        link_detail(doc)
    doc['tags'] = doc.get('tags', []) + [TAG]
    doc['graphTooltip'] = 1
    doc['links'] = [{'type': 'link', 'title': title, 'url': '/d/' + uid, 'keepTime': True}
                    for uid, title in MENU]
    return doc


# --- Instalación dentro del CT 110 -----------------------------------------

NEW = 'dashboards/cloudflare.json'
AGENTS = 'dashboards/agentes.json'
HOUSE = 'elite-casa.json'                   # con qué se generaron los paneles
MOBILE = 'dashboards/movil%s.json'          # una por sección: movil.json, movil-pve.json…


def docker(*args):
    return subprocess.run(['docker', 'compose', *args], cwd=BASE, check=True,
                          capture_output=True, text=True)


def restart():
    docker('up', '-d', 'grafana', 'collector')  # aplica cambios de compose.yaml
    docker('restart', 'grafana', 'collector')


def plugin():
    """El plugin firmado que dibuja la portada, en la versión probada."""
    have = docker('exec', '-T', 'grafana', 'grafana', 'cli', 'plugins', 'ls').stdout
    if f'{atalaya.PLUGIN} @ {atalaya.VERSION}' not in have:
        docker('exec', '-T', 'grafana', 'grafana', 'cli', 'plugins', 'install', atalaya.PLUGIN,
               atalaya.VERSION)


def house():
    """Lo que hay en esta casa: se mira en la configuración, no en si ahora mismo llegan datos."""
    folder = BASE / 'runtime/collector'
    try:
        cloudflare = bool(json.loads((folder / 'guard.json').read_text(encoding='utf-8')).get('cf'))
    except FileNotFoundError:
        cloudflare = False
    except (OSError, ValueError):               # está, pero no se entiende: mejor no esconder nada
        cloudflare = True
    return {'cloudflare': cloudflare, 'npm': (folder / 'keys/npm.key').exists()}


def review():
    """Rehace los paneles si se ha añadido o quitado Cloudflare o Nginx desde que se generaron."""
    try:
        before = json.loads((BASE / HOUSE).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return                                  # sin rediseño, o de una versión que no lo apuntaba
    if before != house():
        revert()
        install()


def install():
    writes, extra = {}, None
    atalaya.CASA = house()
    cloudflare, proxy = atalaya.CASA['cloudflare'], atalaya.CASA['npm']
    for path in (BASE / 'dashboards').glob('*.json'):
        if not path.is_symlink():
            doc = json.loads(path.read_text(encoding='utf-8'))
            if (doc.get('apiVersion', '').startswith('dashboard.grafana.app')
                    and doc.get('metadata', {}).get('name') in LAYOUTS):
                raise SystemExit('El rediseño ya está instalado. Usa «revertir» antes de reinstalar.')
            if doc.get('uid') in LAYOUTS:
                if doc['uid'] == 'infra-npm' and (cloudflare or proxy):
                    extra = cloudflare_dashboard(doc, cloudflare, proxy)
                writes[path] = tabbed(styled(redesign(doc)))
                if doc['uid'] == 'infra-inicio':
                    writes[path] = atalaya.portada(writes[path], attention())
                else:
                    writes[path] = atalaya.panorama(writes[path], doc['uid'], attention())
    missing = set(LAYOUTS) - {d['metadata']['name'] for d in writes.values()}
    if missing or not (BASE / 'dashboards/seguridad.json').is_file():
        raise SystemExit('Faltan paneles (instala antes grafana-seguridad.py). No se modifica nada.')
    backup = Path(tempfile.mkdtemp(prefix='elite-previa-', dir=BASE))
    for path in writes:
        shutil.copy2(path, backup / path.name)
    platform = {path: change for path, change in (
        (BASE / 'compose.yaml', atalaya.compose), (BASE / 'app/collector.py', atalaya.colector))
        if path.is_file()}
    for path in platform:
        shutil.copy2(path, backup / path.name)
    try:
        if BASE / 'compose.yaml' in platform:
            plugin()
        for path, change in platform.items():
            path.write_text(change(path.read_text(encoding='utf-8')), encoding='utf-8')
        for path, doc in writes.items():
            path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding='utf-8')
        finished = list(writes.values())
        for name, doc in ((NEW, extra), (AGENTS, agents_dashboard())):
            if not doc:
                continue
            page = atalaya.panorama(tabbed(styled(doc)), doc['uid'], attention())
            if name == NEW and not cloudflare:
                page = renamed(page)
            (BASE / name).write_text(json.dumps(page, ensure_ascii=False, indent=2), encoding='utf-8')
            finished.append(page)
        # Las vistas de móvil salen de los paneles de PC ya terminados.
        for page in finished:
            mobile = atalaya.movil(page, attention(), f'sum(count_over_time({EVERY_BLOCK} [24h])) or vector(0)',
                                   waiting_expr())
            path = BASE / (MOBILE % mobile['metadata']['name'].removeprefix('infra-movil'))
            path.write_text(json.dumps(mobile, ensure_ascii=False, indent=2), encoding='utf-8')
        (BASE / HOUSE).write_text(json.dumps(atalaya.CASA), encoding='utf-8')
        restart()
    except Exception:
        restore(backup)
        raise
    print('Paneles 01, 02, 03, 05 y 06 rediseñados; 07 · Cloudflare, 08 · Agentes y las siete vistas de móvil, creados. '
          'Respaldo', backup)


def restore(backup):
    for name in ('compose.yaml', 'app/collector.py'):
        saved = backup / Path(name).name
        if saved.exists():
            shutil.copy2(saved, BASE / name)
    for created in (BASE / NEW, BASE / AGENTS, BASE / HOUSE, *BASE.glob(MOBILE % '*')):      # los que creó la instalación
        if not (backup / created.name).exists():
            created.unlink(missing_ok=True)
    for saved in backup.glob('*.json'):
        shutil.copy2(saved, BASE / 'dashboards' / saved.name)
    restart()


def revert():
    backups = sorted(BASE.glob('elite-previa-*'), key=lambda p: p.stat().st_mtime)
    if not backups:
        raise SystemExit('No hay respaldo que restaurar.')
    restore(backups[-1])
    shutil.rmtree(backups[-1])
    print('Restaurado desde', backups[-1])


def taller(panels, heights):
    """Tablas con sitio para varias filas; lo de debajo baja lo mismo."""
    everything = list(every(panels))
    for start, height in heights:
        panel = next(p for p in everything if p['title'].startswith(start))
        extra = height - panel['gridPos']['h']
        if extra > 0:
            top = panel['gridPos']['y']
            panel['gridPos']['h'] = height
            for other in everything:
                if other['gridPos']['y'] > top:
                    other['gridPos']['y'] += extra


def bot_name(config=Path('/root/.aprobaciones.json')):
    """El usuario del bot de los botones. Sin bot o sin red, la columna no sale."""
    try:
        token = json.loads(config.read_text(encoding='utf-8'))['token']
        with urllib.request.urlopen(f'https://api.telegram.org/bot{token}/getMe',
                                    timeout=15) as response:
            return json.load(response)['result']['username']
    except (OSError, ValueError, KeyError):
        return ''


def program():
    """Lo que entra en el CT: el estilo y, detrás, este mismo script."""
    here = Path(__file__)
    ui = {file.name: file.read_text(encoding='utf-8') for file in (here.parent / 'atalaya-ui').iterdir()}
    head = ('import types\n'
            "atalaya = types.ModuleType('atalaya')\n"
            f'atalaya.ATALAYA_UI = {ui!r}\n'
            f"exec(compile({here.with_name(ATALAYA).read_text(encoding='utf-8')!r}, {ATALAYA!r}, 'exec'), atalaya.__dict__)\n")
    return head + '\n'.join(here.with_name(name).read_text(encoding='utf-8')
                            for name in (ESTILO, here.name))


def main():
    parser = argparse.ArgumentParser(description=(__doc__ or 'Rediseño de paneles').splitlines()[0])
    parser.add_argument('accion', choices=('instalar', 'revertir', 'repasar'))
    parser.add_argument('--dentro', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.dentro:
        return {'instalar': install, 'revertir': revert, 'repasar': review}[args.accion]()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ajustes                      # solo en el nodo; dentro del CT no existe
    cfg = ajustes.load()
    done = subprocess.run(['pct', 'exec', str(cfg['monitoring_ct']), '--', 'python3', '-', args.accion,
                           '--dentro'],
                          input=ajustes.localize(program(),
                                           ACORTAR=cfg['acortar'], BOT=bot_name(),
                                           OWN=ajustes.own_pattern(cfg)),
                          text=True)
    if done.returncode:                 # lo que haya pasado ya lo ha dicho dentro
        sys.exit(done.returncode)


if __name__ == '__main__':
    main()
