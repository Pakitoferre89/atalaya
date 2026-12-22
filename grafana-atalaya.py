"""Portada «Atalaya» del panel 01: cabecera, tarjetas, mapa vivo, lateral, disponibilidad y actividad.

No se ejecuta solo: grafana-elite.py lo lleva dentro del CT 110. El dibujo de cada panel está en
atalaya-ui/ (HTML, SVG y CSS que pinta el plugin Business Text).
"""
import json
import re
from pathlib import Path

PLUGIN = 'marcusolsson-dynamictext-panel'
VERSION = '6.3.1'
FILES = ('base.js', 'base.css', 'cabecera.js', 'kpi.js', 'mapa.js', 'lateral.js', 'servicios.js',
         'actividad.js', 'panorama.js')


def ui(name):
    """Dentro del CT el código de los paneles viaja en ATALAYA_UI; en el repositorio, en atalaya-ui/."""
    if 'ATALAYA_UI' in globals():
        return globals()['ATALAYA_UI'][name]
    return (Path(__file__).with_name('atalaya-ui') / name).read_text(encoding='utf-8')


BOOT = '''
const failed = context.panelData && context.panelData.state === 'Error';
context.element.innerHTML = failed
  ? '<div class="at"><div class="card fill">' + h.empty('No se pudo consultar', 'Revisa el colector y Prometheus en el CT de monitorización.') + '</div></div>'
  : render(h.read(context.panelData.series), h);
context.element.style.height = '100%';
'''

# La consulta de «qué atender» la define grafana-elite.py; aquí llega como TODO.
TODO = 'TODO'
NODE_CPU = '100 * max(infra_pve_cpu{recurso=~"node/.+"})'
NODE_MEM = '100 * max(infra_pve_mem{recurso=~"node/.+"}) / max(infra_pve_maxmem{recurso=~"node/.+"})'
# Sin rate(): el contador no acaba en _total y Grafana le pone un aviso al panel.
NET = ('sum(clamp_min(infra_pve_net%s{nombre=~"(?i).*(opnsense|pfsense).*"} - '
       'infra_pve_net%s{nombre=~"(?i).*(opnsense|pfsense).*"} offset 5m, 0)) / 300')
UPTIME = 'avg(100 * avg_over_time(probe_success[24h]%s))'
CVE = 'sum(infra_cve_total{prioridad="critica"}%s)'
EVENTS = '{job="infra_agente"} |~ `"tipo": "(codigo|ejecucion|ciclo|propuesta)"`'


def now(ref, expr, legend=''):
    return ref, expr, 'prometheus', {'instant': True, 'range': False, 'legendFormat': legend}


def over(ref, expr, legend=''):
    return ref, expr, 'prometheus', {'instant': False, 'range': True, 'legendFormat': legend}


def logs(ref, expr):
    return ref, expr, 'loki', {'queryType': 'range', 'maxLines': 200}


# nombre: (x, y, ancho, alto, desde, consultas)
PANELS = {
    'cabecera': (0, 0, 24, 2, None, [now('todo', TODO), now('ficha', 'infra_ficha')]),
    'kpi': (0, 2, 24, 5, '24h', [
        now('h_web', 'min by(web) (probe_success)'),
        now('h_host', '(time() - infra_ultimo) < bool 180'),
        now('h_doc', 'infra_docker'), now('h_gw', 'infra_gateway'),
        now('up', UPTIME % ''), now('prev', UPTIME % ' offset 24h'),
        over('upr', '100 * avg(probe_success)'),
        now('cve', CVE % ''), now('cve7', CVE % ' offset 7d'), over('cvr', CVE % ''),
        now('ip', 'infra_ip_publica')]),
    'mapa': (0, 7, 18, 13, None, [
        now('ficha', 'infra_ficha'), now('pve', 'infra_pve_status'), now('docker', 'infra_docker'),
        now('web', 'infra_web'), now('up', 'min by(web) (probe_success)'), now('gw', 'infra_gateway'),
        now('pcpu', 'max by(nombre) (100 * infra_pve_cpu{recurso=~"lxc/.+"})'),
        now('pmem', 'max by(nombre) (100 * infra_pve_mem{recurso=~"lxc/.+"} '
                    '/ infra_pve_maxmem{recurso=~"lxc/.+"})'),
        now('net', NET % ('in', 'in'))]),
    'lateral': (18, 7, 6, 13, '24h', [
        now('todo', TODO), over('cpur', NODE_CPU), over('memr', NODE_MEM),
        now('net', NET % ('in', 'in')), over('inr', NET % ('in', 'in')), logs('log', EVENTS)]),
    'servicios': (0, 20, 24, 7, '24h', [
        over('hist', 'min by(web) (probe_success)'),
        now('lat', 'avg by(web) (probe_duration_seconds)'),
        now('up24', '100 * min by(web) (avg_over_time(probe_success[24h]))'),
        now('cert', 'min by(web) (probe_ssl_earliest_cert_expiry - time()) / 86400')]),
    'actividad': (0, 27, 24, 5, '7d', [logs('log', EVENTS)]),
}


def query(item, todo):
    ref, expr, kind, extra = item
    return {'kind': 'PanelQuery', 'spec': {'refId': ref, 'hidden': False, 'query': {
        'kind': 'DataQuery', 'group': kind, 'version': 'v0',
        'datasource': {'name': 'infra-prom' if kind == 'prometheus' else 'infra-loki'},
        'spec': dict(extra, expr=todo if expr == TODO else expr)}}}


def envuelve(ident, queries, timing, code):
    options = {'renderMode': 'data', 'content': '<div></div>', 'defaultContent': '<div></div>',
               'styles': ui('base.css'), 'helpers': '', 'wrap': True, 'externalStyles': [],
               'contentPartials': [], 'afterRender': code}
    return {'kind': 'Panel', 'spec': {
        'id': ident, 'title': '', 'description': '', 'links': [], 'transparent': True,
        'data': {'kind': 'QueryGroup', 'spec': {
            'queries': queries, 'transformations': [],
            'queryOptions': timing}},
        'vizConfig': {'kind': 'VizConfig', 'group': PLUGIN, 'version': VERSION, 'spec': {
            'options': options, 'fieldConfig': {'defaults': {}, 'overrides': []}}}}}


def panel(ident, name, todo):
    *_, since, queries = PANELS[name]
    timing = {'timeFrom': since, 'hideTimeOverride': True} if since else {}
    if name in ('kpi', 'lateral'):
        timing['maxDataPoints'] = 120
    if name == 'servicios':
        timing['maxDataPoints'] = 90
    return envuelve(ident, [query(q, todo) for q in queries], timing,
                    ui('base.js') + ui(name + '.js') + BOOT)


IP = '''def ip_publica(known={}):
    """La IP con la que sale a Internet, preguntada a Cloudflare como mucho una vez por hora."""
    if time.time() - known.get('at', 0) > (3600 if known.get('ip') else 600):
        known['at'] = time.time()
        try:
            with urllib.request.urlopen('https://www.cloudflare.com/cdn-cgi/trace', timeout=8) as answer:
                found = re.search(r'^ip=(.+)$', answer.read(4096).decode(), re.M)
            address = ipaddress.ip_address(found.group(1).strip())
            known['ip'] = str(address) if address.is_global else ''
        except Exception as error:
            print('ip publica', type(error).__name__, flush=True)
    return ['infra_ip_publica{ip="%s"} 1' % known['ip']] if known.get('ip') else []


'''
SAVE = 'save(root / "api.prom", "\\n".join(lines) + "\\n")'


GUESTS = r'''def guardar_invitados(data):
    """Los contenedores y máquinas que Proxmox tiene ahora. Una respuesta sin ninguno no vale."""
    names = {}
    for row in data:
        kind, _, number = str(row.get('id', '')).partition('/')
        if kind in ('lxc', 'qemu'):
            names[number] = str(row.get('name', ''))
    if names:
        save(root / "guests.json", json.dumps(names))


def borrados(reports, now):
    """Agentes callados de contenedores que Proxmox ya no tiene, aunque otro use su número."""
    try:
        guests = dict(json.loads((root / "guests.json").read_text()))
    except Exception:
        return set()                          # sin lista de Proxmox no se oculta nada
    nodes = set(reports) | {key.stem for key in (config / 'keys').glob('*.key')}
    gone = set()
    for node in nodes:
        seen, report = reports.get(node, (0, {}))
        if not re.fullmatch(r'ct-\d+', node) or now - seen <= 180:
            continue
        name = guests.get(node[3:])
        host = str(report.get('host', '')).split('.')[0]
        if name is None or (name and host and name.lower() != host.lower()):
            gone.add(node)
    return gone


'''
KEYS = "for key in (config/'keys').glob('*.key'):"


def sin_borrados(source):
    """Un contenedor borrado en Proxmox deja de salir, sin borrar su clave ni sus informes."""
    head = 'def metrics(reports, now):\n'
    loop = re.search(r'^( *)for r in data\["data"\]:', source, re.M)
    if 'def borrados(' in source or head not in source or not loop:
        return source
    source = source.replace(loop[0], loop[1] + 'guardar_invitados(data["data"])\n' + loop[0], 1)
    source = source.replace(KEYS, "for key in [k for k in (config/'keys').glob('*.key') if k.stem not in fuera]:")
    return source.replace(head, GUESTS + head + '    fuera = borrados(reports, now)\n'
                          '    reports = {node: data for node, data in reports.items() if node not in fuera}\n', 1)


def colector(source):
    """El colector publica además infra_ip_publica y olvida los contenedores borrados."""
    if 'def ip_publica(' not in source:
        if SAVE not in source or 'def external():' not in source:
            raise SystemExit('El colector no es el esperado: no se toca nada.')
        source = source.replace('def external():', IP + 'def external():', 1)
        source = source.replace(SAVE, SAVE.replace('join(lines)', 'join(lines + ip_publica())'), 1)
    return sin_borrados(source)


def compose(source):
    """Tema azul noche por defecto y sin permiso para plugins sin firmar."""
    source = re.sub(r'^ *GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS:.*\n', '', source, flags=re.M)
    if 'GF_USERS_DEFAULT_THEME' in source:
        return source
    return re.sub(r'^( *)GF_USERS_DEFAULT_LANGUAGE:.*\n', lambda m: m[0] + m[1] + 'GF_USERS_DEFAULT_THEME: sapphiredusk\n',
                  source, count=1, flags=re.M)


# ---- Páginas 02–08: una pestaña «Panorama» delante de las que ya había ----

# Lo que una tarjeta o un bloque saca de un panel existente (con sus filtros) es ('de', título, nº);
# lo que no estaba en ningún panel va como consulta propia (now/over/logs).
def de(title, index=0):
    return 'de', title, index


def cifra(label, source, **extra):
    return dict(extra, label=label, src=source)


def cifras(*cards):
    return {'tipo': 'cifras', 'cards': list(cards)}


def barras(titulo, source, **extra):
    return dict(extra, tipo='barras', titulo=titulo, src=source)


def curva(titulo, *series, **extra):
    return dict(extra, tipo='curva', titulo=titulo, series=list(series))


def lista(titulo, *sources, **extra):
    return dict(extra, tipo='lista', titulo=titulo, src=list(sources))


EQUIPO = ['/d/infra-servicios?var-equipo=', 'equipo']
FICHA = 'infra_ficha{equipo=~"$equipo"}'
NOMBRE = '* on(equipo) group_left(maquina) max by(equipo, maquina) (infra_ficha)'
SEV = {'crítica': 'bad', 'critica': 'bad', 'alta': 'warn', 'critical': 'bad', 'high': 'warn'}

PAGINAS = {
    'infra-servicios': [
        ('cifras', 0, 0, 24, 5, cifras(
            cifra('En línea', de('En línea'), icon='server'),
            cifra('Con retraso', de('Con retraso'), alert='warn', icon='pulse'),
            cifra('Sin señal', de('Sin señal'), alert='bad', icon='alert'),
            cifra('Servicios fallidos', de('Servicios fallidos'), alert='bad', icon='alert'),
            cifra('Contenedores', de('Contenedores'), icon='box'),
            cifra('Reinicios', de('Reinicios acumulados'), alert='warn', icon='bolt', nota='acumulados'))),
        ('equipos', 0, 5, 8, 14, lista('Equipos', now('e', FICHA), icon='server', nombre=['maquina'],
            detalle=['estado', 'ip', 'equipo'], tono='estado', orden='maquina', enlace=EQUIPO,
            tonos={'En línea': 'good', 'Con retraso': 'warn', 'Sin señal': 'bad'})),
        ('ram', 8, 5, 8, 14, barras('Memoria usada', now('r',
            '100 * max by(nombre) (infra_pve_mem{recurso=~"lxc/.+"} / infra_pve_maxmem{recurso=~"lxc/.+"})'),
            nombre=['nombre'], unit='%', warn=75, bad=90, top=14, icon='box')),
        ('cpu', 16, 5, 8, 14, barras('CPU', now('c', 'max by(nombre) (100 * infra_pve_cpu{recurso=~"lxc/.+"})'),
            nombre=['nombre'], unit='%', warn=75, bad=90, top=14))],
    'infra-pve': [
        ('cifras', 0, 0, 24, 5, cifras(
            cifra('API de Proxmox', de('API de Proxmox'), estado=['Responde', 'Sin respuesta'], icon='link'),
            cifra('CT activos', de('LXC activos'), icon='box'),
            cifra('VM activas', de('VM activas'), icon='server'),
            cifra('Detenidos', de('Detenidos'), icon='alert'),
            cifra('RAM reservada', de('RAM reservada'), unit='%', nota='de la RAM del nodo'))),
        ('uso', 0, 5, 16, 10, curva('Carga del nodo', (over('cpu', '100 * max(infra_pve_cpu{recurso=~"node/.+"})'), 'CPU'),
            (over('ram', '100 * max(infra_pve_mem{recurso=~"node/.+"}) / max(infra_pve_maxmem{recurso=~"node/.+"})'), 'RAM'),
            unit='%', since='24h')),
        ('almacenes', 16, 5, 8, 10, barras('Almacenamiento', de('Almacenamiento  /  Ocupación'), nombre=['pool'],
            unit='%', warn=75, bad=90, icon='server')),
        ('ram', 0, 15, 12, 10, barras('Mayor uso de memoria', now('m',
            '100 * max by(nombre) (infra_pve_mem{recurso=~"(lxc|qemu)/.+"} / infra_pve_maxmem{recurso=~"(lxc|qemu)/.+"})'),
            nombre=['nombre'], unit='%', warn=75, bad=90, icon='box')),
        ('cpu', 12, 15, 12, 10, barras('Mayor uso de CPU', now('c',
            'max by(nombre) (100 * infra_pve_cpu{recurso=~"(lxc|qemu)/.+"})'), nombre=['nombre'], unit='%', warn=75, bad=90))],
    'infra-npm': [
        ('cifras', 0, 0, 24, 5, cifras(
            cifra('Peticiones', de('Peticiones'), icon='globe', nota='en el periodo'),
            cifra('IP distintas', de('IP únicas'), icon='link'),
            cifra('Respuestas 4xx', de('Respuestas 4xx'), alert='warn', icon='alert'),
            cifra('Errores 5xx', de('Respuestas 5xx'), alert='bad', icon='alert'),
            cifra('Activas ahora', de('Activas ahora'), icon='pulse'),
            cifra('Conexiones', de('Conexiones · global'), icon='bolt'))),
        ('trafico', 0, 5, 16, 11, curva('Peticiones cada 5 minutos', (de('Tráfico  /  Peticiones cada 5 min'), ''),
            nombre=['web'])),
        ('dominios', 16, 5, 8, 11, barras('Dominios con más peticiones', de('Dominios  /  Más peticiones'),
            nombre=['web'], icon='globe')),
        ('ips', 0, 16, 24, 10, barras('IP con más peticiones', de('Origen  /  Las 100 IP con más peticiones'),
            nombre=['ip'], icon='link', top=10))],
    'infra-seguridad': [
        ('cifras', 0, 0, 24, 5, cifras(
            cifra('CVE críticos', de('Críticos'), alert='bad', icon='shield'),
            cifra('CVE altos', de('Altos'), alert='warn', icon='shield'),
            cifra('Críticos con arreglo', de('Críticos con arreglo'), alert='bad', icon='check'),
            cifra('Contenedores urgentes', de('Contenedores urgentes'), alert='bad', icon='box'),
            cifra('Explotados hoy', de('Qué importa primero', 0), alert='bad', icon='alert'),
            cifra('Muy probables', de('Qué importa primero', 1), alert='warn', icon='pulse', nota='EPSS alto'))),
        ('evolucion', 0, 5, 16, 10, curva('Evolución de críticos y altos', (now('c',
            'sum(infra_cve_total{equipo=~"$equipo",objetivo=~"$objetivo",prioridad="critica"})'), 'Críticos'), (now('a',
            'sum(infra_cve_total{equipo=~"$equipo",objetivo=~"$objetivo",prioridad="alta"})'), 'Altos'),
            since='7d', rango=True, icon='shield')),
        ('arreglo', 16, 5, 8, 10, barras('Qué los arregla', None, icon='check', items=[
            (de('Qué los arregla', 1), 'Actualizar el CT'), (de('Qué los arregla', 2), 'Actualizar apps propias'),
            (de('Qué los arregla', 3), 'Imágenes de terceros'), (de('Qué los arregla', 4), 'Programas a mano'),
            (de('Qué los arregla', 0), 'Aún sin arreglo')])),
        ('criticos', 0, 15, 12, 11, barras('Críticos por contenedor', de('Críticos por contenedor'),
            nombre=['destino'], icon='box', top=10)),
        ('altos', 12, 15, 12, 11, barras('Altos por contenedor', de('Altos por contenedor'),
            nombre=['destino'], icon='box', top=10))],
    'infra-cloudflare': [
        ('cifras', 0, 0, 24, 5, cifras(
            cifra('Bloqueos', de('Bloqueos'), icon='shield', nota='en el periodo'),
            cifra('Última hora', de('Última hora'), icon='pulse'),
            cifra('IP distintas', de('IP distintas'), icon='link'),
            cifra('Países', de('Países'), icon='globe'),
            cifra('Buscando secretos', de('Buscando secretos'), alert='warn', icon='alert'),
            cifra('Frente al día anterior', de('Frente al día anterior'), unit='%', signo=True))),
        ('horas', 0, 5, 24, 9, curva('Bloqueos por hora', (de('Cuándo  /  Bloqueos por hora'), ''),
            nombre=['accion'], icon='shield',
            traduce={'block': 'Bloqueados', 'managed_challenge': 'Desafío', 'js_challenge': 'Desafío JS', 'challenge': 'Desafío'})),
        ('dominios', 0, 14, 8, 11, barras('Dominios más atacados', de('Dominios  /  Más atacados'),
            nombre=['web'], icon='globe')),
        ('rutas', 8, 14, 8, 11, barras('Qué buscan', de('Rutas  /  Qué buscan'), nombre=['ruta'], icon='code')),
        ('ips', 16, 14, 8, 11, barras('IP más insistentes', de('IP  /  Más insistentes'), nombre=['ip'],
            icon='link'))],
    'infra-agentes': [
        ('cifras', 0, 0, 24, 5, cifras(
            cifra('Te esperan', de('Te esperan'), alert='warn', icon='bolt'),
            cifra('Críticas', de('Críticas'), alert='bad', icon='shield'),
            cifra('Altas', de('Altas'), alert='warn', icon='shield'),
            cifra('Basta actualizar', de('Basta actualizar'), icon='check'),
            cifra('Agentes con fallos', de('Agentes con fallos'), alert='bad', icon='alert'),
            cifra('Repasos', de('Último repaso'), falta=True, icon='spark', nota='en las últimas 26 h'))),
        ('esperan', 0, 5, 8, 14, lista('Te esperan', de('Te esperan  /  Lo que necesita tu botón', 0),
            de('Te esperan  /  Lo que necesita tu botón', 1), nombre=['repo'], detalle=['que'], url='url',
            icon='bolt', vacio='Nada pendiente de ti')),
        ('dependencias', 8, 5, 16, 14, lista('Qué hacer primero', de('Qué hacer primero  /  Dependencias con fallos conocidos'),
            nombre=['nombre', 'proyecto', 'parte'], detalle=['severidad', 'actual', 'ultima', 'arreglo'],
            tono='severidad', tonos=SEV, orden='orden', icon='shield', vacio='Sin dependencias con fallos'))],
}


def pagina(spec, block, todo, number):
    """Un panel de Panorama. Devuelve None si ninguno de sus paneles de origen existe."""
    cfg = {k: v for k, v in block.items() if k not in ('src', 'since', 'rango')}
    panels = {e['spec'].get('title'): e['spec'] for e in spec['elements'].values() if e.get('kind') == 'Panel'}
    queries = []

    def take(source):
        ref = 'q%d' % len(queries)
        if source[0] != 'de':
            queries.append(query((ref,) + source[1:], todo))
            return ref
        _, title, index = source
        found = panels.get(title, {}).get('data', {}).get('spec', {}).get('queries', [])
        if index >= len(found):
            return None
        copy = json.loads(json.dumps(found[index]))
        copy['spec']['refId'] = ref
        copy['spec']['hidden'] = False
        copy['spec']['query']['spec'].pop('format', None)   # las etiquetas, pegadas al número
        queries.append(copy)
        return ref

    if cfg['tipo'] == 'cifras':
        cards = [dict(card, ref=take(card['src'])) for card in cfg['cards']]
        cfg['cards'] = [{k: v for k, v in card.items() if k != 'src'} for card in cards if card['ref']]
    elif cfg['tipo'] == 'curva':
        cfg['series'] = [[ref, label] for ref, label in
                         ((take(source), label) for source, label in cfg['series']) if ref]
    elif 'items' in cfg:
        cfg['items'] = [[ref, label] for ref, label in ((take(s), label) for s, label in cfg['items']) if ref]
    elif cfg['tipo'] == 'barras':
        cfg['ref'] = take(block['src'])
    else:
        cfg['refs'] = [ref for ref in map(take, block['src']) if ref]
    if not queries:
        return None
    if block.get('rango'):
        for item in queries:
            item['spec']['query']['spec'].update(instant=False, range=True)
    timing = {'maxDataPoints': 120}
    if block.get('since'):
        timing.update(timeFrom=block['since'], hideTimeOverride=True)
    code = 'const CFG = %s;\n' % json.dumps(cfg, ensure_ascii=False)
    return envuelve(number, queries, timing, code + ui('base.js') + ui('panorama.js') + BOOT)


def panorama(doc, uid, todo='vector(0) > 0'):
    """Añade «Panorama» delante. Las pestañas que había se quedan como estaban."""
    spec = doc['spec']
    cells = []

    def place(key, x, y, width, height, element):
        spec['elements'][key] = element
        cells.append({'kind': 'GridLayoutItem', 'spec': {
            'x': x, 'y': y, 'width': width, 'height': height,
            'element': {'kind': 'ElementReference', 'name': key}}})

    blocks = [(name, x, y, width, height, pagina(spec, block, todo, 931 + number))
              for number, (name, x, y, width, height, block) in enumerate(PAGINAS[uid])]
    head = panel(930, 'cabecera', todo)
    options = head['spec']['vizConfig']['spec']['options']
    options['afterRender'] = "const PAGE = '%s';\n%s" % (uid, options['afterRender'])
    place('atalaya-cabecera', 0, 0, 24, 2, head)
    for name, x, y, width, height, element in blocks:
        if element:
            place('atalaya-' + name, x, y + 2, width, height, element)
    spec['layout']['spec']['tabs'].insert(0, {'kind': 'TabsLayoutTab', 'spec': {
        'title': 'Panorama', 'layout': {'kind': 'GridLayout', 'spec': {'items': cells}}}})
    spec['links'] = []
    return doc


# Todo lo que enseña la vista de móvil. Las dos consultas de registros llegan de grafana-elite.py.
def movil_consultas(bloqueos, esperan):
    loki = lambda ref, expr: (ref, expr, 'loki', {'queryType': 'instant'})
    return [
        now('todo', TODO), now('ficha', 'infra_ficha'),
        now('h_web', 'min by(web) (probe_success)'), now('h_host', '(time() - infra_ultimo) < bool 180'),
        now('h_doc', 'infra_docker'), now('h_gw', 'infra_gateway'), now('up', UPTIME % ''),
        now('cve', CVE % ''), now('altos', 'sum(infra_cve_total{prioridad="alta"})'), now('ip', 'infra_ip_publica'),
        now('pcpu', 'max by(nombre) (100 * infra_pve_cpu{recurso=~"lxc/.+"})'),
        now('pmem', 'max by(nombre) (100 * infra_pve_mem{recurso=~"lxc/.+"} / infra_pve_maxmem{recurso=~"lxc/.+"})'),
        now('up24', '100 * min by(web) (avg_over_time(probe_success[24h]))'),
        now('lat', 'avg by(web) (probe_duration_seconds)'),
        over('cpur', NODE_CPU), over('memr', NODE_MEM), now('net', NET % ('in', 'in')),
        loki('cf', bloqueos), loki('esperan', esperan), logs('log', EVENTS)]


def movil(todo='vector(0) > 0', bloqueos='vector(0)', esperan='vector(0)'):
    """El panel «infra-movil»: una sola columna para verlo desde el teléfono."""
    queries = [query(q, todo) for q in movil_consultas(bloqueos, esperan)]
    element = envuelve(960, queries, {'timeFrom': '24h', 'hideTimeOverride': True, 'maxDataPoints': 60},
                       ui('base.js') + ui('movil.js') + BOOT)
    return {'apiVersion': 'dashboard.grafana.app/v2', 'kind': 'Dashboard', 'metadata': {'name': 'infra-movil'},
            'spec': {
                'title': 'Atalaya · Móvil', 'tags': ['infraestructura'], 'links': [], 'annotations': [],
                'editable': True, 'preload': False, 'cursorSync': 'Off', 'variables': [],
                'timeSettings': {'from': 'now-24h', 'to': 'now', 'autoRefresh': '1m',
                                 'autoRefreshIntervals': ['1m', '5m'], 'hideTimepicker': True,
                                 'fiscalYearStartMonth': 0, 'timezone': 'browser'},
                'elements': {'atalaya-movil': element},
                'layout': {'kind': 'GridLayout', 'spec': {'items': [{'kind': 'GridLayoutItem', 'spec': {
                    'x': 0, 'y': 0, 'width': 24, 'height': 54,
                    'element': {'kind': 'ElementReference', 'name': 'atalaya-movil'}}}]}}}}


def portada(doc, todo='vector(0) > 0'):
    """Pone la portada en «Ahora» y junta en «Detalle» todos los paneles que ya había."""
    spec = doc['spec']
    split = {}
    for index, tab in enumerate(spec['layout']['spec']['tabs']):
        for item in tab['spec']['layout']['spec']['items']:
            split.setdefault(index, []).append(item['spec'])
    detail, y = [], 0
    for index in sorted(split):   # cada pestaña antigua, debajo de la anterior
        base = min(cell['y'] for cell in split[index])
        detail += [{'kind': 'GridLayoutItem', 'spec': dict(cell, y=cell['y'] - base + y)}
                   for cell in split[index]]
        y = max(cell['spec']['y'] + cell['spec']['height'] for cell in detail)
    cells = []
    for number, (name, (x, top, width, height, *_)) in enumerate(PANELS.items()):
        key = 'atalaya-' + name
        spec['elements'][key] = panel(900 + number, name, todo)
        cells.append({'kind': 'GridLayoutItem', 'spec': {
            'x': x, 'y': top, 'width': width, 'height': height,
            'element': {'kind': 'ElementReference', 'name': key}}})
    spec['layout']['spec']['tabs'] = [
        {'kind': 'TabsLayoutTab', 'spec': {'title': title, 'layout': {
            'kind': 'GridLayout', 'spec': {'items': items}}}}
        for title, items in (('Ahora', cells), ('Detalle', detail))]
    spec['links'] = []                                 # la cabecera ya lleva la navegación
    return doc
