#!/usr/bin/env python3
"""Paneles «02 · Equipos» y «06 · Seguridad». Ejecutar en la Shell del nodo Proxmox.

    python3 grafana-seguridad.py instalar
    python3 grafana-seguridad.py revertir
"""
import argparse
import json
import shutil
import subprocess
import tempfile
import time
import sys
from pathlib import Path

BASE = Path('/opt/monitor-compose')
UID = 'infra-seguridad'
ANCHOR = "        for row in r.get('apps',[]):\n"
PATCH = """            if row.get('resumen'):
                m('cve_total', int(row['total']), objetivo=str(row['objetivo'])[:96],
                  prioridad=str(row['prioridad'])[:16], corregible=str(row['corregible'])[:2])
                continue
"""


INTEL = """            if row.get('inteligencia'):
                if row.get('tipo') == 'bd_horas':
                    m('cve_db_edad_horas', int(row['total']))
                else:
                    m('cve_inteligencia', int(row['total']), objetivo=str(row['objetivo'])[:96],
                      tipo=str(row['tipo'])[:16])
                continue
"""


DETAIL = """            if row.get('inteligencia_cve'):
                m('cve_detalle', int(row.get('epss') or 0), objetivo=str(row['objetivo'])[:96],
                  tipo=str(row['tipo'])[:16], cve=str(row['cve'])[:32],
                  paquete=str(row.get('paquete', '-'))[:96], version=str(row.get('version', '-'))[:96])
                continue
"""


def patch_collector(source):
    if source.count(ANCHOR) != 1:
        raise ValueError('El colector instalado no se reconoce; no se modifica.')
    if "'cve_total'" not in source:
        source = source.replace(ANCHOR, ANCHOR + PATCH)
    if "'cve_inteligencia'" not in source:
        source = source.replace(ANCHOR, ANCHOR + INTEL)
    if "'cve_detalle'" not in source:
        source = source.replace(ANCHOR, ANCHOR + DETAIL)
    return source


# --- Panel -----------------------------------------------------------------

PROM = {'type': 'prometheus', 'uid': 'infra-prom'}
PVE = ('max by(equipo,maquina) (label_replace(label_replace('
       'infra_pve_status{recurso=~"lxc/[0-9]+"} @ end(), '
       '"equipo", "ct-$1", "recurso", "lxc/(.+)"), "maquina", "$1", "nombre", "(.+)") >= bool 0)')
NAMES = ('max by(equipo,maquina) (topk by(equipo) (1, ' + PVE + ')) or on(equipo) '
         'max by(equipo,maquina) (last_over_time(infra_ficha[24h] @ end()) >= bool 0)')
OWN = ''        # contenedores de tus proyectos; los pone la configuración al instalar
TOTAL = 'infra_cve_total{equipo=~"$equipo",objetivo=~"$objetivo"%s}'
FINDING = 'infra_aviso{equipo=~"$equipo",fuente=~"Trivy / ($objetivo)",corregida=~"%s",prioridad=~"%s"}'
LEVELS = [('critica', 4, 'Crítica', 'dark-red'), ('alta', 3, 'Alta', 'orange'),
          ('media', 2, 'Media', 'yellow'), ('baja', 1, 'Baja', 'blue'),
          ('desconocida', 0, 'Sin clasificar', 'gray')]


def named(expr):
    """Añade el nombre de Proxmox sin perder lo que no esté en el inventario."""
    return (f'(({expr}) * on(equipo) group_left(maquina) ({NAMES})) '
            f'or ignoring(maquina) label_replace(({expr}), "maquina", "$1", "equipo", "(.+)")')


def target(expr, ref='A', table=False, legend=None):
    item = {'datasource': PROM, 'expr': expr, 'refId': ref}
    if table:
        item.update(instant=True, range=False, format='table')
    if legend:
        item['legendFormat'] = legend
    return item


def steps(*pairs):
    return {'mode': 'absolute', 'steps': [{'value': v, 'color': c} for v, c in pairs]}


def override(column, **props):
    keys = {'thresholds': 'thresholds', 'mappings': 'mappings', 'links': 'links',
            'width': 'custom.minWidth', 'unit': 'unit'}
    values = [{'id': keys[k], 'value': v} for k, v in props.items()]
    if 'thresholds' in props or 'mappings' in props:
        values.append({'id': 'custom.cellOptions', 'value': {'type': 'color-text'}})
    return {'matcher': {'id': 'byName', 'options': column}, 'properties': values}


def stat(ident, title, x, targets, color, description=''):
    return {'id': ident, 'type': 'stat', 'title': title, 'description': description,
            'datasource': PROM, 'gridPos': {'x': x, 'y': 0, 'w': 6, 'h': 4}, 'targets': targets,
            'options': {'colorMode': 'background', 'graphMode': 'area',
                        'reduceOptions': {'calcs': ['lastNotNull']}},
            'fieldConfig': {'defaults': {'noValue': 'Sin analizar', 'decimals': 0,
                                         'color': {'mode': 'fixed', 'fixedColor': color}},
                            'overrides': []}}


def table(ident, title, grid, targets, transforms, overrides, sort):
    return {'id': ident, 'type': 'table', 'title': title, 'datasource': PROM, 'gridPos': grid,
            'targets': targets, 'transformations': transforms,
            'options': {'cellHeight': 'sm', 'sortBy': [{'displayName': sort, 'desc': True}],
                        'footer': {'show': False}},
            'fieldConfig': {'defaults': {'custom': {'filterable': True, 'align': 'auto'},
                                         'color': {'mode': 'thresholds'},
                                         'thresholds': steps((None, 'transparent'))},
                            'overrides': overrides}}


def organize(hidden, names):
    return {'id': 'organize', 'options': {
        'excludeByName': {k: True for k in hidden},
        'indexByName': {k: i for i, k in enumerate(names)},
        'renameByName': names}}


def overview():
    def total(extra):
        return f'sum by(equipo,objetivo) ({TOTAL % extra})'

    # Cada gravedad con su color; los ceros, apagados.
    columns = [('A', 'Críticos', ',prioridad="critica"', 'red'),
               ('B', 'Altos', ',prioridad="alta"', 'orange'),
               ('C', 'Medios', ',prioridad="media"', 'yellow'),
               ('D', 'Bajos', ',prioridad="baja"', 'blue'),
               ('E', 'Arreglables', ',corregible="si"', 'green')]
    targets = [target(named(total(extra)), ref, table=True) for ref, _, extra, _ in columns]
    urgent = (f'(({total(chr(44) + "prioridad=" + chr(34) + "critica" + chr(34) + ",corregible=" + chr(34) + "si" + chr(34))}) >bool 0) * 2 '
              f'+ (({total(chr(44) + "corregible=" + chr(34) + "si" + chr(34))}) >bool 0)')
    targets.append(target(named(urgent), 'F', table=True))
    renames = {'maquina': 'Equipo', 'objetivo': 'Contenedor o sistema'}
    renames.update({f'Value #{ref}': title for ref, title, _, _ in columns})
    renames['Value #F'] = 'Estado'
    state = [{'type': 'value', 'options': {
        '0': {'text': '○ Vigilar', 'color': '#6e7180', 'index': 0},
        '1': {'text': '● Actualizar', 'color': 'yellow', 'index': 1},
        '3': {'text': '● Urgente', 'color': 'red', 'index': 2}}}]
    overrides = [override(title, thresholds=steps((None, '#6e7180'), (1, color)))
                 for _, title, _, color in columns]
    overrides.append(override('Estado', mappings=state, width=110))
    for _, title, _, _ in columns:
        overrides.append(override(title, width=100 if title == 'Arreglables' else 80))
    overrides.append(override('Equipo', width=170))
    result = table(5, 'Por contenedor · CVE distintos', {'x': 0, 'y': 33, 'w': 24, 'h': 19}, targets,
                 [{'id': 'merge', 'options': {}}, organize(['Time', 'equipo'], renames)],
                 overrides, 'Críticos')
    # Etiqueta también en las cifras. Grafana solo la pinta sobre texto (que sigue ordenando como
    # número) y con el modo de color declarado; el estilo común la dejaría como texto de color.
    figures = [title for _, title, _, _ in columns]
    for item in result['fieldConfig']['overrides']:
        for prop in item['properties']:
            if prop['id'] == 'custom.cellOptions':
                prop['value'] = {'type': 'pill'}
        if item['matcher']['options'] in figures and any(p['id'] == 'thresholds' for p in item['properties']):
            item['properties'].append({'id': 'color', 'value': {'mode': 'thresholds'}})
    result['transformations'].append({'id': 'convertFieldType', 'options': {
        'fields': {}, 'conversions': [{'targetField': name, 'destinationType': 'string'} for name in figures]}})
    result['fieldConfig']['defaults']['custom']['filterable'] = False
    return result


def findings(ident, title, grid, fixed, levels):
    """Lista de avisos; el valor de la serie es la gravedad para poder ordenar."""
    parts = [f'({FINDING % (fixed, key)}) * {value}' for key, value, _, _ in LEVELS if key in levels]
    badge = [{'type': 'value', 'options': {
        str(value): {'text': text, 'color': color, 'index': value}
        for _, value, text, color in LEVELS}}]
    link = [{'title': 'Abrir ficha del CVE', 'targetBlank': True,
             'url': 'https://osv.dev/vulnerability/${__value.raw}'}]
    renames = {'Value': 'Severidad', 'maquina': 'Equipo', 'fuente': 'Origen', 'paquete': 'Paquete',
               'version': 'Instalada', 'corregida': 'Corregida en', 'cve': 'CVE'}
    return table(ident, title, grid, [target(named(' or '.join(parts)), table=True)],
                 [organize(['Time', 'equipo', 'instance', 'job', 'prioridad', '__name__'], renames)],
                 [override('Severidad', mappings=badge, width=110), override('CVE', links=link)],
                 'Severidad')


def bars(ident, title, grid, targets, unit, thresholds):
    targets = [dict(item, instant=True, range=False) for item in targets]   # un valor por equipo
    return {'id': ident, 'type': 'bargauge', 'title': title, 'datasource': PROM, 'gridPos': grid,
            'targets': targets, 'options': {'orientation': 'horizontal', 'displayMode': 'basic',
                                            'reduceOptions': {'calcs': ['lastNotNull']}},
            'fieldConfig': {'defaults': {'unit': unit, 'min': 0, 'thresholds': thresholds,
                                         'color': {'mode': 'thresholds'}}, 'overrides': []}}


def query_variable(name, label, query, regex=''):
    return {'name': name, 'label': label, 'type': 'query', 'datasource': PROM, 'query': query,
            'definition': query, 'regex': regex, 'multi': True, 'includeAll': True,
            'allValue': '.*', 'refresh': 2, 'sort': 1,
            'current': {'text': 'All', 'value': '$__all'}}


def choice(name, label, options):
    items = [{'text': t, 'value': v, 'selected': i == 0} for i, (t, v) in enumerate(options)]
    return {'name': name, 'label': label, 'type': 'custom', 'options': items,
            'query': ','.join(f'{t} : {v}' for t, v in options),
            'current': {'text': options[0][0], 'value': options[0][1]}}


def instant(expr, ref='A', legend=None):
    return dict(target(expr, ref, legend=legend), instant=True, range=False)


def card(title, x, expr, color, description=''):
    item = stat(0, title, x, [instant(expr)], color, description)
    item['gridPos'] = {'x': x // 4 % 3 * 8, 'y': x // 12 * 4, 'w': 8, 'h': 4}
    item['options'].update(graphMode='none', justifyMode='center')
    return item


def chart(kind, title, grid, targets, options, defaults=None, overrides=(), transforms=(),
          description=''):
    return {'type': kind, 'title': title, 'description': description, 'datasource': PROM,
            'gridPos': dict(zip(('x', 'y', 'w', 'h'), grid)), 'targets': targets,
            'options': options, 'transformations': list(transforms),
            'fieldConfig': {'defaults': defaults or {}, 'overrides': list(overrides)}}


def paint(name, color):
    return {'matcher': {'id': 'byName', 'options': name},
            'properties': [{'id': 'color', 'value': {'mode': 'fixed', 'fixedColor': color}}]}


def causes_panel(own, total=TOTAL):
    """Qué arregla cada fallo grave: separa lo que espera, lo que se parchea y lo que hay que desplegar."""
    serious = ',prioridad=~"critica|alta"'
    third = 'Paquetes del CT|Programas a mano' + (f'|{own}' if own else '')
    kinds = [
        ('Sin corrección publicada', ',corregible="no"', 'gray',
         'Nadie puede arreglarlos todavía. Te avisaré cuando salga la corrección.'),
        ('Parche del sistema', ',corregible="si",objetivo="Paquetes del CT"', 'green',
         'Los parches de las 04:00 los instalan solos.'),
        ('Imagen propia', f',corregible="si",objetivo=~"{own or "^$"}"', 'orange',
         'Se arreglan al desplegar de nuevo tu proyecto.'),
        ('Imagen de terceros', f',corregible="si",objetivo!~"{third}"', 'purple',
         'Bases de datos y otras imágenes: hay que actualizar la imagen.'),
        ('Programas a mano', ',corregible="si",objetivo="Programas a mano"', 'yellow',
         'Instalados fuera de apt: se actualizan a mano.')]
    return chart('stat', 'Qué los arregla', (0, 8, 24, 5),
                 [instant(f'sum({total % (extra + serious)}) or vector(0)', chr(65 + i), legend=name)
                  for i, (name, extra, _, _) in enumerate(kinds)],
                 {'colorMode': 'background', 'graphMode': 'none', 'textMode': 'value_and_name',
                  'justifyMode': 'center', 'orientation': 'auto', 'wideLayout': False,
                  'reduceOptions': {'calcs': ['lastNotNull']}},
                 {'decimals': 0, 'color': {'mode': 'fixed', 'fixedColor': 'blue'}},
                 overrides=[paint(name, color) for name, _, color, _ in kinds],
                 description='Críticos y altos según quién los puede arreglar. ' +
                             ' '.join(f'{name}: {hint}' for name, _, _, hint in kinds))


def priority_panel():
    """Qué importa primero: explotados, probables y con arreglo en otra fuente, más la edad de la base."""
    def intel(kind):
        return f'sum(infra_cve_inteligencia{{equipo=~"$equipo",objetivo=~"$objetivo",tipo="{kind}"}})'
    names = ['Explotados activamente', 'Probables (EPSS ≥ 10 %)', 'Otra fuente sí tiene arreglo',
             'Base de datos (horas)']
    exprs = [intel('explotado'), intel('epss_alto'), intel('otra_fuente'),
             'max(infra_cve_db_edad_horas)']
    old = {'id': 'thresholds', 'value': {'mode': 'absolute', 'steps': [
        {'color': 'green', 'value': None}, {'color': 'red', 'value': 72}]}}
    return chart('stat', 'Qué importa primero', (0, 13, 24, 4),
                 [instant(expr, chr(65 + i), legend=name) for i, (name, expr) in enumerate(zip(names, exprs))],
                 {'colorMode': 'background', 'graphMode': 'none', 'textMode': 'value_and_name',
                  'justifyMode': 'center', 'orientation': 'auto', 'wideLayout': False,
                  'reduceOptions': {'calcs': ['lastNotNull']}},
                 {'decimals': 0, 'noValue': 'sin datos', 'color': {'mode': 'fixed', 'fixedColor': 'blue'}},
                 overrides=[paint(names[0], 'dark-red'), paint(names[1], 'orange'),
                            paint(names[2], 'green'),
                            *[override(name, links=[{
                                'title': 'Ver cuáles son', 'url': '/d/' + UID +
                                '?viewPanel=__DETALLE__&var-tipo=' + kind + '&${__url_time_range}'}])
                              for name, kind in KINDS],
                            {'matcher': {'id': 'byName', 'options': names[3]},
                             'properties': [old, {'id': 'color', 'value': {'mode': 'thresholds'}},
                                            {'id': 'unit', 'value': 'h'}]}],
                 description='Explotados: están en el catálogo KEV de CISA (se usan de verdad). '
                             'Probables: EPSS de 10 % o más. Otra fuente: críticos y altos sin '
                             'corrección para los que OSV.dev sí conoce una versión corregida. '
                             'Base de datos: horas desde la última actualización de Trivy (rojo '
                             'desde 72). «sin datos» no significa «ninguno».')


KINDS = [('Explotados activamente', 'explotado'), ('Probables (EPSS ≥ 10 %)', 'epss_alto'),
         ('Otra fuente sí tiene arreglo', 'otra_fuente')]
DETAIL_TITLE = 'Detalle de qué importa primero · elige el tipo en «Detalle»'


def detail_panel(y):
    """Los CVE que hay detrás de cada tarjeta de «Qué importa primero»."""
    expr = 'infra_cve_detalle{equipo=~"$equipo",objetivo=~"$objetivo",tipo="$tipo"}'
    link = [{'title': 'Abrir ficha del CVE', 'targetBlank': True,
             'url': 'https://osv.dev/vulnerability/${__value.raw}'}]
    renames = {'maquina': 'Equipo', 'objetivo': 'Contenedor o sistema', 'cve': 'CVE',
               'paquete': 'Paquete', 'version': 'Instalada', 'Value': 'EPSS (%)'}
    result = table(0, DETAIL_TITLE, {'x': 0, 'y': y, 'w': 24, 'h': 12},
                   [target(named(expr), table=True)],
                   [organize(['Time', 'equipo', 'instance', 'job', 'tipo', '__name__'], renames)],
                   [override('CVE', links=link), override('EPSS (%)', width=110, unit='percent',
                    thresholds=steps((None, '#6e7180'), (10, 'orange'), (50, 'red')))], 'EPSS (%)')
    result['description'] = ('Muestra los 30 más probables de cada tipo en cada equipo; el total de '
                             'la tarjeta es exacto. EPSS: probabilidad de explotación según FIRST.')
    return result


def resolve_detail(doc):
    """Los enlaces de las tarjetas apuntan al panel de detalle, sea cual sea su número."""
    found = next(p for p in doc['panels'] if p.get('title') == DETAIL_TITLE)
    return json.loads(json.dumps(doc).replace('__DETALLE__', str(found['id'])))


def severity_donut():
    return chart('piechart', 'Reparto por gravedad', (0, 4, 6, 12),
                 [instant(f'sum by(prioridad) ({TOTAL % ""})', legend='{{prioridad}}')],
                 {'pieType': 'donut', 'displayLabels': ['percent'],
                  'reduceOptions': {'calcs': ['lastNotNull']},
                  'legend': {'displayMode': 'table', 'placement': 'bottom', 'values': ['value']}},
                 overrides=[paint(key, color) for key, _, _, color in LEVELS])


def risk(title, x, level, color):
    total = f'sum by(equipo,objetivo) ({TOTAL % (",prioridad=" + chr(34) + level + chr(34))})'
    joined = f'label_join({named(total)}, "destino", " · ", "maquina", "objetivo")'
    return ranking(title, (x, 4, 9, 12), f'topk(12, sum by(destino) ({joined}) > 0)',
                   '{{destino}}', color)


def traffic_lights():
    total = f'sum by(equipo) ({TOTAL % (",prioridad=" + chr(34) + "critica" + chr(34))})'
    return chart('stat', 'Semáforo por equipo · CVE críticos', (0, 16, 24, 6),
                 [instant(f'sum by(maquina) ({named(total)})', legend='{{maquina}}')],
                 {'colorMode': 'background', 'graphMode': 'none', 'textMode': 'value_and_name',
                  'justifyMode': 'center', 'orientation': 'auto', 'wideLayout': False,
                  'reduceOptions': {'calcs': ['lastNotNull']}},
                 {'decimals': 0, 'color': {'mode': 'thresholds'},
                  'thresholds': steps((None, 'green'), (1, 'orange'), (8, 'dark-red'))},
                 description='Verde: sin críticos. Naranja: de 1 a 7. Rojo: 8 o más.')


def ranking(title, grid, expr, legend, color, links=(), description=''):
    return chart('bargauge', title, grid, [instant(expr, legend=legend)],
                 {'orientation': 'horizontal', 'displayMode': 'gradient', 'valueMode': 'color',
                  'showUnfilled': True, 'reduceOptions': {'calcs': ['lastNotNull']}},
                 {'min': 0, 'decimals': 0, 'links': list(links),
                  'color': {'mode': 'fixed', 'fixedColor': color}},
                 description=description)


def unwatched():
    """Lo que ningún análisis cubre, para que no falte en silencio."""
    watched = f'max by(maquina) ({named("max by(equipo) (infra_senal)")})'
    machines = ('label_replace(infra_pve_status{recurso=~"(lxc|qemu)/.+"}, '
                '"maquina", "$1", "nombre", "(.*)") unless on(maquina) (' + watched + ')')
    state = [{'type': 'value', 'options': {
        '0': {'text': '○ Apagado', 'color': '#6e7180', 'index': 0},
        '1': {'text': '● Encendido sin agente', 'color': 'orange', 'index': 1}}}]
    first = table(0, 'Sin vigilar · máquinas', {'x': 0, 'y': 70, 'w': 9, 'h': 8},
                  [target(machines, table=True)],
                  [organize(['Time', '__name__', 'equipo', 'instance', 'job', 'nombre'],
                            {'maquina': 'Máquina', 'recurso': 'ID', 'Value': 'Estado'})],
                  [override('Estado', mappings=state)], 'Estado')
    programs = named('infra_aplicacion{equipo=~"$equipo",nombre="Sin vigilar"}')
    second = table(0, 'Sin vigilar · programas y contenedores', {'x': 9, 'y': 70, 'w': 15, 'h': 8},
                   [target(programs, table=True)],
                   [organize(['Time', '__name__', 'equipo', 'instance', 'job', 'nombre', 'version',
                              'Value'],
                             {'maquina': 'Equipo', 'dependencia': 'Qué', 'declarada': 'Motivo'})],
                   [], 'Equipo')
    return [first, second]


def updates():
    """Qué cambió de versión y cuánto ha bajado el riesgo."""
    def worst(level):
        return (f'max_over_time((sum by(equipo,objetivo) ({TOTAL % (",prioridad=" + chr(34) + level + chr(34))}))'
                '[7d:5m])')

    def now(level):
        return f'sum by(equipo,objetivo) ({TOTAL % (",prioridad=" + chr(34) + level + chr(34))})'

    columns = [('A', 'Críticos antes', worst('critica')), ('B', 'Críticos hoy', now('critica')),
               ('C', 'Altos antes', worst('alta')), ('D', 'Altos hoy', now('alta'))]
    renames = {'maquina': 'Equipo', 'objetivo': 'Contenedor o sistema'}
    renames.update({f'Value #{ref}': title for ref, title, _ in columns})
    result = table(0, 'Resultado de actualizar · máximo de 7 días frente a hoy',
                   {'x': 0, 'y': 62, 'w': 24, 'h': 12},
                   [target(named(expr), ref, table=True) for ref, _, expr in columns],
                   [{'id': 'merge', 'options': {}}, organize(['Time', 'equipo'], renames)],
                   [], 'Altos antes')
    result['fieldConfig']['defaults']['custom']['filterable'] = False
    changes = table(0, 'Qué se ha actualizado', {'x': 0, 'y': 74, 'w': 24, 'h': 8},
                    [target(named('infra_aplicacion{equipo=~"$equipo",nombre="Cambio"}'), table=True)],
                    [organize(['Time', '__name__', 'equipo', 'instance', 'job', 'nombre', 'Value'],
                              {'declarada': 'Fecha', 'maquina': 'Equipo', 'dependencia': 'Qué',
                               'version': 'Antes → ahora'})],
                    [], 'Fecha')
    patches = table(0, 'Parches automáticos', {'x': 0, 'y': 82, 'w': 24, 'h': 6},
                    [target(named('infra_aplicacion{equipo=~"$equipo",nombre="Parches"}'), table=True)],
                    [organize(['Time', '__name__', 'equipo', 'instance', 'job', 'nombre', 'Value'],
                              {'declarada': 'Fecha', 'maquina': 'Equipo', 'dependencia': 'Resultado',
                               'version': 'Paquetes'})],
                    [], 'Fecha')
    return [result, changes, patches]


def shown_and_found(y):
    """La lista se corta en 300 avisos por equipo, primero lo más grave; el total no se corta nunca."""
    some = 'prioridad=~"$severidad",corregida=~"$correccion"'
    shown = f'count(count by(equipo,fuente,cve) (infra_aviso{{equipo=~"$equipo",fuente=~"Trivy / ($objetivo)",{some}}})) or vector(0)'
    found = f'sum({TOTAL % (",prioridad=~" + chr(34) + "$severidad" + chr(34))}) or vector(0)'
    return chart('stat', 'Cuántos avisos se ven aquí', (0, y, 24, 3),
                 [instant(shown, 'A', legend='En esta lista'), instant(found, 'B', legend='Encontrados')],
                 {'colorMode': 'none', 'graphMode': 'none', 'textMode': 'value_and_name', 'justifyMode': 'center',
                  'orientation': 'vertical', 'wideLayout': True, 'reduceOptions': {'calcs': ['lastNotNull']}},
                 {'decimals': 0, 'color': {'mode': 'fixed', 'fixedColor': 'blue'}},
                 description='La lista enseña como mucho 300 avisos por equipo, primero los más graves. «Encontrados» los '
                             'cuenta todos, con o sin corrección, y es con lo que decide Atalaya.')


def dashboard():
    count = lambda extra: f'sum({TOTAL % extra})'
    fresh = 'count((time() - infra_aviso_ts{equipo=~"$equipo"}) < 86400) or vector(0)'
    urgent_total = 'sum by(equipo,objetivo) (' + TOTAL % ',prioridad="critica",corregible="si"' + ')'
    urgent = f'count({urgent_total} > 0) or (0 * {count("")})'
    coverage = card('Equipos al día', 20, fresh, 'blue', 'Analizados en las últimas 24 horas.')
    full = findings(0, 'Todos los avisos (filtra con los selectores de arriba)',
                    {'x': 0, 'y': 82, 'w': 24, 'h': 14}, '$correccion',
                    tuple(key for key, *_ in LEVELS))
    full['targets'][0]['expr'] = full['targets'][0]['expr'].replace(
        'infra_aviso{', 'infra_aviso{prioridad=~"$severidad",')
    top = 'infra_aviso{equipo=~"$equipo",prioridad=~"%s"}'
    panels = [
        card('Críticos', 0, count(',prioridad="critica"'), 'dark-red'),
        card('Altos', 4, count(',prioridad="alta"'), 'orange'),
        card('Críticos con arreglo', 8, count(',prioridad="critica",corregible="si"'), 'red',
             'Lo primero que conviene actualizar.'),
        card('Contenedores urgentes', 12, urgent, 'purple',
             'Sistemas o contenedores con algún crítico que ya tiene corrección.'),
        card('Con corrección', 16, count(',corregible="si"'), 'green'),
        coverage,
        severity_donut(),
        risk('Críticos por contenedor', 6, 'critica', 'dark-red'),
        risk('Altos por contenedor', 15, 'alta', 'orange'),
        traffic_lights(),
        overview(),
        ranking('Paquetes con más críticos y altos', (0, 22, 12, 11),
                'topk(10, count by(paquete) (infra_aviso{equipo=~"$equipo",prioridad=~"critica|alta",paquete!~"linux-libc-dev.*"}))', '{{paquete}}', 'orange',
                description='Sin las cabeceras del kernel (linux-libc-dev), que un CT no ejecuta. '
                            'Calculado sobre los avisos enviados (máximo 300 por equipo).'),
        ranking('CVE críticos presentes en más equipos', (12, 22, 12, 11),
                f'topk(10, count by(cve) (count by(cve,equipo) ({top % "critica"})))', '{{cve}}',
                'dark-red', links=[{'title': 'Abrir ficha del CVE', 'targetBlank': True,
                                    'url': 'https://osv.dev/vulnerability/${__field.labels.cve}'}]),
        findings(0, 'Qué hacer primero · críticos y altos con corrección',
                 {'x': 0, 'y': 52, 'w': 24, 'h': 10}, '[^—].*', ('critica', 'alta')),
        {'type': 'timeseries', 'title': 'Evolución de críticos y altos', 'datasource': PROM,
         'timeFrom': '7d', 'interval': '5m',
         'gridPos': {'x': 0, 'y': 62, 'w': 16, 'h': 8},
         'targets': [target('sum by(prioridad) (' + TOTAL % ',prioridad=~"critica|alta"' + ')',
                            legend='{{prioridad}}')],
         'fieldConfig': {'defaults': {'custom': {'lineWidth': 2, 'fillOpacity': 25,
                                                 'gradientMode': 'opacity', 'spanNulls': True,
                                                 'showPoints': 'always', 'pointSize': 5,
                                                 'lineInterpolation': 'smooth'}},
                         'overrides': [paint('critica', 'dark-red'), paint('alta', 'orange')]}},
        bars(0, 'Actualizaciones APT pendientes', {'x': 16, 'y': 62, 'w': 8, 'h': 8},
             [target(named('infra_apt{equipo=~"$equipo"}'), legend='{{maquina}}')], 'none',
             steps((None, 'green'), (1, 'yellow'), (20, 'orange'))),
        *unwatched(),
        {'type': 'row', 'title': 'Lista completa', 'collapsed': True,
         'gridPos': {'x': 0, 'y': 78, 'w': 24, 'h': 1}, 'panels': [shown_and_found(79), full]},
        bars(0, 'Antigüedad del último análisis', {'x': 0, 'y': 79, 'w': 24, 'h': 8},
             [target(named('time() - infra_aviso_ts{equipo=~"$equipo"}'), legend='{{maquina}}')], 's',
             steps((None, 'green'), (129600, 'orange'), (604800, 'red'))),
    ]
    for item in panels:  # hueco para el resultado de las actualizaciones
        if item['gridPos']['y'] >= 62:
            item['gridPos']['y'] += 26
    panels += updates()
    for item in panels[6:]:  # las tarjetas ocupan dos filas
        item['gridPos']['y'] += 4
    causes = causes_panel(OWN)
    for item in panels:  # hueco para «Qué los arregla», justo bajo las tarjetas
        if item['gridPos']['y'] >= causes['gridPos']['y']:
            item['gridPos']['y'] += causes['gridPos']['h']
    panels.append(causes)
    priority = priority_panel()
    for item in panels:  # y «Qué importa primero» justo debajo
        if item['gridPos']['y'] >= priority['gridPos']['y']:
            item['gridPos']['y'] += priority['gridPos']['h']
    panels.append(priority)
    panels.append(detail_panel(max(p['gridPos']['y'] + p['gridPos']['h'] for p in panels)))
    variables = [
        query_variable('equipo', 'Equipo', f'query_result({NAMES})',
                       '/equipo="(?<value>[^"]+)".*maquina="(?<text>[^"]+)"/'),
        query_variable('objetivo', 'Contenedor o sistema', 'label_values(infra_cve_total, objetivo)'),
        query_variable('severidad', 'Severidad', 'label_values(infra_aviso, prioridad)'),
        choice('correccion', 'Corrección', [('Todos', '.*'), ('Solo con corrección', '[^—].*')]),
        choice('tipo', 'Detalle', [(name, kind) for name, kind in KINDS]),
    ]
    return resolve_detail(number({'uid': UID, 'title': '06 · Seguridad | CVE y software', 'schemaVersion': 39,
                   'tags': ['infra', 'seguridad'], 'time': {'from': 'now-30d', 'to': 'now'},
                   'refresh': '30s', 'templating': {'list': variables}, 'panels': panels,
                   'graphTooltip': 1,
                   'links': [{'type': 'link', 'title': title, 'url': '/d/' + uid} for title, uid in
                             (('Resumen', 'infra-inicio'), ('Equipos', 'infra-servicios'))]}))


# --- Fusión de «02 · Inventario» y «10 · Agentes» ----------------------------

def flatten(panels):
    for p in panels:
        if p.get('type') != 'row':
            yield p
        yield from flatten(p.get('panels', []))


def pick(doc, title):
    for p in flatten(doc['panels']):
        if p.get('title') == title or (title.endswith('…') and p.get('title', '').startswith(title[:-1])):
            return json.loads(json.dumps(p))
    raise ValueError(f'No se encuentra el panel «{title}»; no se modifica nada.')


def place(item, x, y, w, h):
    item['gridPos'] = {'x': x, 'y': y, 'w': w, 'h': h}
    return item


def row(title, y, panels):
    return {'type': 'row', 'title': title, 'collapsed': True,
            'gridPos': {'x': 0, 'y': y, 'w': 24, 'h': 1}, 'panels': panels}


def number(doc):
    ident = 0
    for p in doc['panels']:
        for item in (p, *p.get('panels', [])):
            ident += 1
            item['id'] = ident
    return doc


def relink(doc):
    """Apunta a Equipos lo que iba a Agentes, sin dejar botones repetidos."""
    doc = json.loads(json.dumps(doc).replace('infra-agentes', 'infra-servicios'))
    links, seen = [], set()
    for link in doc.get('links', []):
        url = link.get('url', '').split('?')[0]
        if url and url in seen:
            continue
        seen.add(url)
        if url.startswith('/d/infra-servicios'):
            link['title'] = 'Equipos'
        links.append(link)
    if doc.get('uid') != UID and not any(u.startswith('/d/' + UID) for u in seen):
        links.append({'type': 'link', 'title': 'Seguridad', 'url': '/d/' + UID})
    doc['links'] = links
    return doc


def merge(services, agents, security):
    cards = [pick(agents, t) for t in ('En línea', 'Con retraso', 'Sin señal', 'Sin primer envío')]
    cards += [pick(services, t) for t in ('Servicios activos', 'Servicios fallidos',
                                          'Contenedores', 'Reinicios acumulados')]
    panels = [place(card, i % 4 * 6, i // 4 * 4, 6, 4) for i, card in enumerate(cards)]
    directory = place(pick(agents, 'Directorio…'), 0, 8, 24, 11)
    directory['description'] = ('En línea: informe reciente. Con retraso: más de 90 s. '
                                'Sin señal: más de 180 s.')
    panels.append(directory)
    y = 19
    for pair in (('RAM utilizada', 'Disco raíz'), ('Swap utilizada', 'Tiempo desde el arranque'),
                 ('Docker · CPU…', 'Docker · RAM…')):
        found = [place(pick(agents, t), i * 12, y, 12, 7) for i, t in enumerate(pair)]
        if pair[0] == 'Swap utilizada':
            found[0].setdefault('fieldConfig', {}).setdefault('defaults', {})['noValue'] = 'Sin swap'
        panels += found
        y += 7
    panels.append(place(pick(agents, 'Continuidad…'), 0, y, 24, 7))
    panels += [place(pick(agents, t), i * 8, y + 7, 8, 7) for i, t in enumerate(
        ('Mayor retraso…', 'Menor continuidad…', 'Cambios de estado…'))]
    y += 14
    panels += [
        row('Servicios del sistema', y, [
            place(pick(services, 'Servicios activos por equipo'), 0, y + 1, 24, 7),
            place(pick(services, 'Servicios del sistema'), 0, y + 8, 24, 12)]),
        row('Contenedores Docker', y + 1, [
            place(pick(services, 'Docker · imagen y salud'), 0, y + 2, 24, 10)]),
        row('Publicaciones de NPM', y + 2, [
            place(pick(services, 'Publicaciones de NPM'), 0, y + 3, 24, 8)])]

    selector = query_variable('equipo', 'Equipo', f'query_result({NAMES})',
                              '/equipo="(?<value>[^"]+)".*maquina="(?<text>[^"]+)"/')
    teams = dict(services, uid='infra-servicios', title='02 · Equipos | Estado e inventario',
                 panels=panels, templating={'list': [selector]})

    security = json.loads(json.dumps(security))
    bottom = max(p['gridPos']['y'] + p['gridPos']['h'] for p in security['panels'])
    security['panels'] += [
        place(pick(agents, 'Reinicio del sistema'), 0, bottom, 24, 6),
        row('Versiones instaladas', bottom + 6, [
            place(pick(agents, 'Aplicaciones y dependencias…'), 0, bottom + 7, 24, 12)])]
    one_selector = lambda doc: json.loads(
        json.dumps(doc).replace('$host', '$equipo').replace('${host', '${equipo'))
    return number(relink(one_selector(teams))), number(relink(one_selector(security)))


# --- Instalación dentro del CT 110 -----------------------------------------

def compose(*args):
    return subprocess.run(['docker', 'compose', *args], cwd=BASE, check=True,
                          capture_output=True, text=True).stdout


def collector_answers():
    probe = "import urllib.request as u;u.urlopen('http://127.0.0.1:9280/metrics',timeout=10).read()"
    for _ in range(20):
        try:
            compose('exec', '-T', 'collector', 'python', '-c', probe)
            return True
        except subprocess.CalledProcessError:
            time.sleep(2)
    return False


def restore(backup):
    shutil.copyfile(backup / 'collector.py', BASE / 'app/collector.py')
    folder = BASE / 'dashboards'
    if not (backup / 'dashboards/seguridad.json').is_file():
        (folder / 'seguridad.json').unlink(missing_ok=True)
    for saved in (backup / 'dashboards').glob('*.json'):
        shutil.copy2(saved, folder / saved.name)
    compose('restart', 'collector', 'grafana')


def provisioned():
    found = {}
    for path in (BASE / 'dashboards').glob('*.json'):
        if not path.is_symlink():
            doc = json.loads(path.read_text())
            found[doc.get('uid')] = (path, doc)
    return found


def plan():
    """Ficheros a escribir y a retirar, calculados antes de tocar nada."""
    found = provisioned()
    security, writes, removes = dashboard(), {}, []
    if 'infra-agentes' in found:
        if 'infra-servicios' not in found:
            raise ValueError('Falta el panel 02; no se modifica nada.')
        teams, security = merge(found['infra-servicios'][1], found['infra-agentes'][1], security)
        writes[found['infra-servicios'][0]] = teams
        removes.append(found['infra-agentes'][0])
    elif (BASE / 'dashboards/seguridad.json').is_file():
        raise ValueError('La fusión ya está instalada. Usa «revertir» antes de reinstalar.')
    for uid, (path, doc) in found.items():
        if uid not in ('infra-agentes', 'infra-servicios', UID):
            changed = relink(doc)
            if changed != doc:
                writes[path] = changed
    writes[BASE / 'dashboards/seguridad.json'] = security
    return writes, removes


def install():
    collector = BASE / 'app/collector.py'
    if './app/collector.py:' not in compose('config') and '/app/collector.py' not in compose('config'):
        raise SystemExit('El colector no está montado desde app/. No se modifica nada.')
    source = collector.read_text()
    patched = patch_collector(source)
    compile(patched, 'collector.py', 'exec')
    writes, removes = plan()
    backup = Path(tempfile.mkdtemp(prefix='seguridad-previa-', dir=BASE))
    shutil.copy2(collector, backup / 'collector.py')
    (backup / 'dashboards').mkdir()
    for path in (BASE / 'dashboards').glob('*.json'):
        shutil.copy2(path, backup / 'dashboards' / path.name)
    try:
        collector.write_text(patched)
        for path, doc in writes.items():
            path.write_text(json.dumps(doc, ensure_ascii=False, indent=2))
            path.chmod(0o644)
        for path in removes:
            path.unlink()
        compose('restart', 'collector', 'grafana')
        if not collector_answers():
            raise RuntimeError('El colector no responde.')
    except Exception:
        restore(backup)
        raise
    print('Paneles 02 y 06 instalados. Respaldo', backup)


def revert():
    backups = sorted(BASE.glob('seguridad-previa-*'), key=lambda p: p.stat().st_mtime)
    if not backups:
        raise SystemExit('No hay respaldo que restaurar.')
    restore(backups[0])
    print('Restaurado desde', backups[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('accion', choices=('instalar', 'revertir'))
    parser.add_argument('--dentro', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.dentro:
        return install() if args.accion == 'instalar' else revert()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ajustes                      # solo en el nodo; dentro del CT no existe
    cfg = ajustes.load()
    subprocess.run(['pct', 'exec', str(cfg['monitoring_ct']), '--', 'python3', '-', args.accion,
                    '--dentro'],
                   input=ajustes.localize(Path(__file__).read_text(encoding='utf-8'),
                                          OWN=ajustes.own_pattern(cfg)),
                   text=True, check=True)


if __name__ == '__main__':
    main()
