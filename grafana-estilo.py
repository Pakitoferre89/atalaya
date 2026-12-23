# Estilo «Centro de control» y pestañas de los paneles.
# No se ejecuta solo: grafana-elite.py lo lleva pegado delante al entrar en el CT.
import json

# Colores de estado validados para fondo oscuro; lo que no es un estado va neutro.
GOOD, WARNING, SERIOUS, CRITICAL, ACCENT = '#0aac23', '#fbb315', '#f18a59', '#dc3c3d', '#3987e5'
PALETTE = {'green': GOOD, 'yellow': WARNING, 'orange': SERIOUS, 'red': CRITICAL,
           'dark-red': CRITICAL, 'blue': ACCENT, 'dark-blue': ACCENT, 'purple': '#9085e9'}

SOLID = ('Estado general', 'Salidas a Internet')            # los únicos con fondo de color
# Tarjetas cuyo dato tiene historia en Prometheus: llevan la curva del último día.
HISTORY = ('Webs operativas', 'Equipos', 'Disponibilidad · 24 h', 'CVE críticos', 'En línea',
           'Contenedores', 'Servicios fallidos', 'LXC activos', 'VM activas', 'Críticos', 'Altos',
           'Críticos con arreglo', 'Contenedores urgentes')
GAUGES = ('CPU del nodo', 'RAM del nodo', 'RAM reservada')

# Pestañas por panel. Cada una recoge paneles (o filas enteras) por el principio del título;
# lo que no encaja en ninguna se queda en la primera.
TABS = {
    'infra-inicio': [('Ahora', ()), ('Detalle', (
        'Mayor latencia', 'RAM utilizada', 'Disco raíz', 'Detalle:'))],
    'infra-servicios': [('Inventario', ('Publicaciones',)), ('Recursos', ('Recursos por equipo',)),
                        ('Docker', ('Docker ·', 'Contenedores Docker')),
                        ('Diagnóstico', ('Diagnóstico', 'Servicios del sistema'))],
    'infra-pve': [('Nodo', ()), ('Máquinas', ('Contenedores y máquinas', 'Mayor ')),
                  ('Red y disco', ('Red ', 'Disco de los contenedores'))],
    'infra-npm': [('Tráfico', ()), ('Seguridad web', ('Seguridad web',)),
                  ('Tiempos y agentes', ('IP y tiempos', 'Tendencias', 'Agentes ·')),
                  ('Conexiones', ('Conexiones por estado', 'Streams')),
                  ('Incidencias', ('Incidencias',))],
    'infra-seguridad': [
        ('Resumen', ()),
        ('Prioridad', ('Qué hacer primero', 'Detalle de qué importa', 'Paquetes con más',
                       'CVE críticos presentes', 'Resultado de actualizar', 'Qué se ha actualizado',
                       'Parches automáticos', 'Reinicio del sistema')),
        ('Por equipo', ('Por contenedor', 'Actualizaciones APT', 'Antigüedad', 'Sin vigilar')),
        ('Detalle', ('Lista completa', 'Todos los avisos', 'Versiones instaladas'))],
    'infra-cloudflare': [
        ('Resumen', ()), ('Origen', ('Desde dónde', 'Motivos', 'Navegadores')),
        ('Detalle', ('Detalle  /', 'Diagnóstico')), ('Lo que pasa', ('Lo que Cloudflare',))],
    'infra-agentes': [
        ('Hoy', ('Qué hacer primero', '¿Te afecta?')),
        ('Proyectos', ('Proyectos', 'Evolución y agentes')),
        ('Propuestas', ('Cambios propuestos',)),
        ('Dependencias', ('Detalle', 'Imágenes y sistemas', 'Todas las dependencias'))],
}


def leaves(panels):
    for panel in panels:
        if panel['type'] == 'row':
            yield from leaves(panel.get('panels', []))
        else:
            yield panel


# --- Estilo -----------------------------------------------------------------

def repaint(node):
    """Cambia los colores con nombre por los de la paleta, estén donde estén."""
    if isinstance(node, dict):
        return {k: repaint(v) for k, v in node.items()}
    if isinstance(node, list):
        return [repaint(v) for v in node]
    return PALETTE.get(node, node) if isinstance(node, str) else node


def style_stat(panel):
    title = panel['title']
    options = panel.setdefault('options', {})
    defaults = panel.setdefault('fieldConfig', {}).setdefault('defaults', {})
    options['colorMode'] = 'background' if title in SOLID else 'value'
    marks = defaults.get('thresholds', {}).get('steps', [])
    if len(marks) == 1 or defaults.get('color', {}).get('mode') == 'fixed':
        # un solo color no informa de nada
        defaults['color'] = {'mode': 'thresholds'}
        defaults['thresholds'] = {'mode': 'absolute', 'steps': [{'value': None, 'color': 'text'}]}
    if title in GAUGES:
        panel['type'] = 'gauge'
        defaults.update(min=0, max=100)
        if len(defaults.get('thresholds', {}).get('steps', [])) < 2:
            defaults['color'] = {'mode': 'thresholds'}
            defaults['thresholds'] = {'mode': 'absolute', 'steps': [
                {'value': None, 'color': GOOD}, {'value': 75, 'color': SERIOUS},
                {'value': 90, 'color': CRITICAL}]}
        panel['options'] = {
            'reduceOptions': {'calcs': ['lastNotNull']}, 'shape': 'gauge',
            'barWidthFactor': 0.4, 'sparkline': False, 'showThresholdMarkers': False,
            'effects': {'barGlow': True, 'centerGlow': True, 'gradient': True}}
        return
    targets = panel.get('targets', [])
    loki = (panel.get('datasource') or {}).get('uid') == 'infra-loki'
    if title in HISTORY and targets and not loki:
        options.update(graphMode='area', justifyMode='auto')
        panel.update(timeFrom='24h', hideTimeOverride=True, maxDataPoints=1440)     # un punto por minuto: la cifra es la de ahora
        for target in targets:
            target.update(instant=False, range=True)


def style_series(panel):
    custom = panel.setdefault('fieldConfig', {}).setdefault('defaults', {}).setdefault('custom', {})
    if custom.get('drawStyle') == 'bars':
        custom.update(gradientMode='hue', fillOpacity=80)
        return
    custom.update(lineInterpolation='smooth', lineWidth=2, fillOpacity=18,
                  gradientMode='opacity', showPoints='never', spanNulls=True)


def words(mappings):
    """¿La columna traduce valores a un juego de estados? Esos se ven como etiqueta.

    No las de texto libre (expresiones: la etiqueta lo partiría por las comas) ni las que solo
    ponen nombre a un valor suelto de una columna de números.
    """
    return (all(m.get('type') == 'value' for m in mappings)
            and sum(len(m.get('options', {})) for m in mappings) > 1)


def numeric(mappings):
    """Estados guardados como número. Los que ya son texto no se convierten: saldrían entre comillas."""
    return all(key.lstrip('-').isdigit() for m in mappings for key in m.get('options', {}))


def style_table(panel):
    config = panel.setdefault('fieldConfig', {})
    # Todas las tablas se pueden filtrar por cualquier columna.
    config.setdefault('defaults', {}).setdefault('custom', {})['filterable'] = True
    badges = []
    for override in config.get('overrides', []):
        override['properties'] = [p for p in override['properties'] if p['id'] != 'custom.filterable']
        props = {p['id']: p for p in override['properties']}
        cell = props.get('custom.cellOptions')
        if not cell or cell['value'].get('type') not in ('color-text', 'color-background', 'pill'):
            continue
        # La traducción puede ser de la columna o de la tabla entera (salvo para las que puntúan por umbrales).
        mappings = (props['mappings']['value'] if 'mappings' in props
                    else [] if 'thresholds' in props else config['defaults'].get('mappings', []))
        state = bool(mappings) and words(mappings)
        # Una cifra que ya pide etiqueta se respeta: sigue siendo número y ordena bien.
        figure = cell['value']['type'] == 'pill' and 'thresholds' in props
        cell['value'] = {'type': 'pill' if state or figure else 'color-text'}
        if state and override['matcher'].get('id') == 'byName' and numeric(mappings):
            badges.append(override['matcher']['options'])
    if badges:
        # La etiqueta de Grafana solo toma color en columnas de texto: un estado numérico saldría en blanco.
        panel.setdefault('transformations', []).append({'id': 'convertFieldType', 'options': {
            'fields': {}, 'conversions': [{'targetField': name, 'destinationType': 'string'} for name in badges]}})


def styled(doc):
    for panel in leaves(doc['panels']):
        if panel['type'] == 'stat':
            style_stat(panel)
        elif panel['type'] == 'timeseries':
            style_series(panel)
        elif panel['type'] == 'table':
            style_table(panel)
        elif panel['type'] == 'gauge':
            panel.setdefault('options', {})['effects'] = {
                'barGlow': True, 'centerGlow': True, 'gradient': True}
    doc['panels'] = repaint(doc['panels'])
    return doc


# --- Paso al formato con pestañas -------------------------------------------

def query(target, fallback):
    source = target.get('datasource') or fallback or {}
    return {'kind': 'PanelQuery', 'spec': {
        'refId': target.get('refId', 'A'), 'hidden': target.get('hide', False),
        'query': {'kind': 'DataQuery', 'group': source.get('type', 'prometheus'), 'version': 'v0',
                  'datasource': {'name': source.get('uid', '')},
                  'spec': {k: v for k, v in target.items()
                           if k not in ('datasource', 'refId', 'hide')}}}}


def transformation(item):
    spec = {k: v for k, v in item.items() if k != 'id'}
    spec.setdefault('options', {})
    return {'kind': 'Transformation', 'group': item['id'], 'spec': spec}


def element(panel):
    source = panel.get('datasource')
    wanted = ('interval', 'timeFrom', 'hideTimeOverride', 'maxDataPoints', 'timeShift')
    config = panel.get('fieldConfig') or {}
    return {'kind': 'Panel', 'spec': {
        'id': panel['id'], 'title': panel.get('title', ''),
        'description': panel.get('description', ''), 'links': panel.get('links', []),
        'data': {'kind': 'QueryGroup', 'spec': {
            'queries': [query(t, source) for t in panel.get('targets', [])],
            'transformations': [transformation(t) for t in panel.get('transformations', [])],
            'queryOptions': {k: panel[k] for k in wanted if k in panel}}},
        'vizConfig': {'kind': 'VizConfig', 'group': panel['type'], 'version': '', 'spec': {
            'options': panel.get('options', {}),
            'fieldConfig': {'defaults': config.get('defaults', {}),
                            'overrides': config.get('overrides', [])}}}}}


def variable(item):
    shown = {'name': item['name'], 'label': item.get('label', ''), 'hide': 'dontHide',
             'skipUrlSync': False,
             'current': item.get('current') or {'text': '', 'value': ''}}
    if item['type'] == 'textbox':
        return {'kind': 'TextVariable', 'spec': dict(shown, query=item.get('query', ''))}
    shown.update(options=item.get('options', []), multi=item.get('multi', False),
                 includeAll=item.get('includeAll', False), allowCustomValue=True)
    if 'allValue' in item:
        shown['allValue'] = item['allValue']
    if item['type'] == 'custom':
        return {'kind': 'CustomVariable', 'spec': dict(shown, query=item['query'])}
    if item['type'] != 'query':
        raise ValueError('Variable sin convertir: ' + item['type'])
    source = item.get('datasource') or {}
    asked = item.get('query') or item.get('definition', '')
    if not isinstance(asked, dict):
        asked = {'query': asked, 'refId': item['name']}
    order = {1: 'alphabeticalAsc', 2: 'alphabeticalDesc', 3: 'numericalAsc', 4: 'numericalDesc'}
    shown.update(
        refresh='onDashboardLoad' if item.get('refresh') == 1 else 'onTimeRangeChanged',
        regex=item.get('regex', ''), sort=order.get(item.get('sort'), 'disabled'),
        definition=item.get('definition', asked.get('query', '')),
        query={'kind': 'DataQuery', 'group': source.get('type', 'prometheus'), 'version': 'v0',
               'datasource': {'name': source.get('uid', 'infra-prom')}, 'spec': asked})
    return {'kind': 'QueryVariable', 'spec': shown}


def compact(cells):
    """Sube cada panel hasta apoyarse en el de arriba: sin huecos al repartir en pestañas."""
    placed = []
    for panel, x, y, w, h in sorted(cells, key=lambda c: (c[2], c[1])):
        top = max((py + ph for _, px, py, pw, ph in placed if px < x + w and x < px + pw),
                  default=0)
        placed.append((panel, x, top, w, h))
    return placed


def distribute(doc):
    """(nombre, [(panel, x, y, w, h)]) de cada pestaña, en el orden de TABS."""
    rules = TABS[doc['uid']]
    groups = {name: [] for name, _ in rules}
    order = 0

    def home(*titles):              # primero el título del panel; luego el de su fila
        for title in titles:
            for name, starts in rules:
                if starts and title.startswith(starts):
                    return name
        return rules[0][0]

    # Cada fila es un bloque aparte: sus posiciones solo tienen sentido entre ellas.
    section = ''                    # una fila abierta titula lo que viene detrás
    for top in sorted(doc['panels'], key=lambda p: (p['gridPos']['y'], p['gridPos']['x'])):
        inner = top.get('panels', []) if top['type'] == 'row' else [top]
        if top['type'] == 'row':
            section = '' if inner else top.get('title', '')
        if not inner:
            continue
        base = min(p['gridPos']['y'] for p in inner)
        for panel in inner:
            g = panel['gridPos']
            heading = top.get('title', '') if top['type'] == 'row' else section
            name = home(panel.get('title', ''), heading)
            block = top['gridPos']['y'] if top['type'] != 'row' else 10000 + order
            groups[name].append((panel, g['x'], block * 1000 + g['y'] - base if top['type'] == 'row'
                                 else g['y'] * 1000, g['w'], g['h']))
        order += 1
    return [(name, compact(groups[name])) for name, _ in rules if groups[name]]


# Los cambios que aplica Atalaya, marcados en las gráficas donde ayudan a entender un salto. Los escribe bot/actividad.py.
MARKED = ('infra-pve', 'infra-servicios', 'infra-seguridad')


def changes_note():
    ask = '{job="infra_atalaya", tipo="cambio"} | json'
    return {'kind': 'AnnotationQuery', 'spec': {
        'name': 'Cambios de Atalaya', 'enable': True, 'hide': False, 'iconColor': '#0aac23', 'builtIn': False,
        'query': {'kind': 'DataQuery', 'group': 'loki', 'version': 'v0', 'datasource': {'name': 'infra-loki'},
                  'spec': {'expr': ask, 'queryType': 'range', 'refId': 'Anno'}},
        'legacyOptions': {'expr': ask, 'maxLines': 200, 'titleFormat': '{{que}} · {{equipo}}', 'textFormat': '{{resultado}} {{motivo}}',
                          'tagKeys': ''}}}


def tabbed(doc):
    elements, tabs = {}, []
    for name, cells in distribute(doc):
        items = []
        for panel, x, y, w, h in cells:
            key = f'panel-{panel["id"]}'
            elements[key] = element(panel)
            items.append({'kind': 'GridLayoutItem', 'spec': {
                'x': x, 'y': y, 'width': w, 'height': h,
                'element': {'kind': 'ElementReference', 'name': key}}})
        tabs.append({'kind': 'TabsLayoutTab', 'spec': {
            'title': name, 'layout': {'kind': 'GridLayout', 'spec': {'items': items}}}})
    links = [dict({'icon': '', 'tooltip': '', 'tags': [], 'asDropdown': False,
                   'targetBlank': False, 'includeVars': False}, **link)
             for link in doc.get('links', [])]
    time = doc.get('time') or {'from': 'now-3h', 'to': 'now'}
    return {'apiVersion': 'dashboard.grafana.app/v2', 'kind': 'Dashboard',
            'metadata': {'name': doc['uid']},
            'spec': {
                'title': doc['title'], 'tags': doc.get('tags', []), 'links': links,
                'annotations': [changes_note()] if doc['uid'] in MARKED else [], 'editable': True, 'preload': False,
                'cursorSync': {1: 'Crosshair', 2: 'Tooltip'}.get(doc.get('graphTooltip'), 'Off'),
                'variables': [variable(v) for v in doc.get('templating', {}).get('list', [])],
                'timeSettings': {
                    'from': time['from'], 'to': time['to'], 'autoRefresh': doc.get('refresh', ''),
                    'autoRefreshIntervals': ['30s', '1m', '5m', '15m', '1h'],
                    'hideTimepicker': False, 'fiscalYearStartMonth': 0, 'timezone': 'browser'},
                'elements': elements,
                'layout': {'kind': 'TabsLayout', 'spec': {'tabs': tabs}}}}
