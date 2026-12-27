"""Portada «Atalaya» del panel 01: cabecera, tarjetas, mapa vivo, lateral, disponibilidad y actividad.

No se ejecuta solo: grafana-elite.py lo lleva dentro del CT 110. El dibujo de cada panel está en
atalaya-ui/ (HTML, SVG y CSS que pinta el plugin Business Text).
"""
import json
import re
from pathlib import Path
from urllib.parse import quote

PLUGIN = 'marcusolsson-dynamictext-panel'
VERSION = '6.3.1'
REFRESCO = '30s'         # los paneles abiertos se ponen al día solos
FILES = ('base.js', 'base.css', 'pulso.js', 'pulso.css', 'cabecera.js', 'kpi.js', 'mapa.js', 'lateral.js', 'servicios.js',
         'actividad.js', 'panorama.js', 'tactil.js', 'armazon.js', 'movil.js', 'nativo.js', 'movil.css',
         'cuaderno.js', 'aplicables.js', 'cuaderno-pc.js', 'cuaderno-movil.js', 'cuaderno.css', 'cuaderno-movil.css')


# Lo que hay en esta instalación; grafana-elite.py lo mira al generar los paneles.
CASA = {'cloudflare': True, 'npm': True}


def ui(name):
    """Dentro del CT el código de los paneles viaja en ATALAYA_UI; en el repositorio, en atalaya-ui/."""
    text = (globals()['ATALAYA_UI'][name] if 'ATALAYA_UI' in globals()
            else (Path(__file__).with_name('atalaya-ui') / name).read_text(encoding='utf-8'))
    return text.replace('const CASA = {"cloudflare": true, "npm": true};', 'const CASA = %s;' % json.dumps(CASA), 1)


BOOT = '''
const failed = context.panelData && context.panelData.state === 'Error';
context.element.innerHTML = failed
  ? '<div class="at"><div class="card fill">' + h.empty('No se pudo consultar', 'Revisa el colector y Prometheus en el CT de monitorización.') + '</div></div>'
  : render(h.read(h.frescas(context.panelData.series)), h);
context.element.style.height = '100%';
'''

# La consulta de «qué atender» la define grafana-elite.py; aquí llega como TODO.
TODO = 'TODO'
YA = '_ya'                # la consulta gemela que pregunta por el valor de ahora
NODE_CPU = '100 * max(infra_pve_cpu{recurso=~"node/.+"})'
NODE_MEM = '100 * max(infra_pve_mem{recurso=~"node/.+"}) / max(infra_pve_maxmem{recurso=~"node/.+"})'
# Sin rate(): el contador no acaba en _total y Grafana le pone un aviso al panel.
FIREWALL = '{nombre=~"(?i).*(opnsense|pfsense).*"}'
NET = ('(sum(clamp_min(infra_pve_netin' + FIREWALL + ' - infra_pve_netin' + FIREWALL + ' offset 5m, 0)) / 300) '
       'or sum(infra_nodo_red{sentido="in"})')     # el del nodo solo existe sin cortafuegos en Proxmox
UPTIME = 'avg(100 * avg_over_time(probe_success[24h]%s))'
CVE = 'sum(infra_cve_total{prioridad="critica"}%s)'
EVENTS = '{job="infra_agente"} |~ `"tipo": "(codigo|ejecucion|ciclo|propuesta)"`'


def now(ref, expr, legend=''):
    return ref, expr, 'prometheus', {'instant': True, 'range': False, 'legendFormat': legend}


def over(ref, expr, legend=''):
    return ref, expr, 'prometheus', {'instant': False, 'range': True, 'legendFormat': legend}


def logs(ref, expr, lines=200):
    return ref, expr, 'loki', {'queryType': 'range', 'maxLines': lines}


# Lo que hace Atalaya ahora mismo: solo interesa la última línea. La escribe bot/actividad.py.
MARCAS = logs('marcas-do-not-chunk', '{job="infra_atalaya", tipo="cambio"}')
PULSO = logs('pulso-do-not-chunk', '{job="infra_atalaya", tipo="estado"}', 1)


# nombre: (x, y, ancho, alto, desde, consultas)
PANELS = {
    'cabecera': (0, 0, 24, 2, '6h', [now('todo', TODO), now('ficha', 'infra_ficha'), PULSO]),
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
        now('net', NET), now('nodo', 'infra_nodo_red')]),
    'lateral': (18, 7, 6, 13, '24h', [
        now('todo', TODO), over('cpur', NODE_CPU), over('memr', NODE_MEM),
        now('net', NET), over('inr', NET), now('nodo', 'infra_nodo_red'), logs('log', EVENTS)]),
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


def estilos(movil=False):
    """Los de cada vista, con la hoja del pulso, que es la misma en las dos."""
    return ui('movil.css') + ui('pulso.css').replace('.at ', '.at.movil ') if movil else ui('base.css') + ui('pulso.css')


def con_su_ahora(queries):
    """Las consultas y, por cada gráfica de Prometheus, la misma preguntada para este instante (h.frescas las junta)."""
    twins = []
    for item in queries:
        asked = item['spec']['query']
        if asked['group'] == 'prometheus' and asked['spec'].get('range', 'instant' not in asked['spec']):
            twin = json.loads(json.dumps(item))
            twin['spec']['refId'] += YA
            twin['spec']['query']['spec'].update(instant=True, range=False)
            twins.append(twin)
    return queries + twins


def envuelve(ident, queries, timing, code, movil=False, mas=''):
    options = {'renderMode': 'data', 'content': '<div></div>', 'defaultContent': '<div></div>',
               'styles': estilos(movil) + mas, 'helpers': '', 'wrap': True, 'externalStyles': [],
               'contentPartials': [], 'afterRender': code}
    return {'kind': 'Panel', 'spec': {
        'id': ident, 'title': '', 'description': '', 'links': [], 'transparent': True,
        'data': {'kind': 'QueryGroup', 'spec': {
            'queries': con_su_ahora(queries), 'transformations': [],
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
    head = name == 'cabecera'
    return envuelve(ident, [query(q, todo) for q in queries], timing,
                    ui('base.js') + (ui('pulso.js') if head else '') + ui(name + '.js') + BOOT
                    + ("if (!failed) return pulsar(context, h.read(h.frescas(context.panelData.series)));\n" if head else ''))


IP = '''def ip_publica(known={}):
    """La IP con la que sale a Internet, preguntada como mucho una vez por hora."""
    if time.time() - known.get('at', 0) > (3600 if known.get('ip') else 600):
        known['at'] = time.time()
        for service in ('https://www.cloudflare.com/cdn-cgi/trace', 'https://api.ipify.org'):
            try:
                with urllib.request.urlopen(service, timeout=8) as answer:
                    found = re.search(r'^(?:ip=)?([^=\\s]+)$', answer.read(4096).decode(), re.M)
                address = ipaddress.ip_address(found.group(1))
                known['ip'] = str(address) if address.is_global else ''
                break
            except Exception as error:
                print('ip publica', type(error).__name__, flush=True)
    return ['infra_ip_publica{ip="%s"} 1' % known['ip']] if known.get('ip') else []


'''
# Lo que contaría un OPNsense, para quien no lo tiene. Con él configurado, manda él.
SALIDAS = r'''import socket


def proxmox(path):
    """Una consulta de solo lectura a Proxmox, con el acceso que ya hay."""
    c = json.loads((config / "pve.json").read_text())
    req = urllib.request.Request(c["url"].split("/api2/json")[0] + "/api2/json" + path,
                                 headers={"Authorization": c["authorization"]})
    ctx = ssl.create_default_context(cafile=c.get("ca"))
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=8))["data"]


def contesta(host, *ports, rechazo=False):
    """¿Hay alguien en esa dirección? Con «rechazo», negar la conexión también es contestar."""
    for port in ports:
        try:
            socket.create_connection((host, port), 2).close()
            return True
        except ConnectionRefusedError:
            if rechazo:
                return True
        except OSError:
            pass
    return False


def salidas(lines, known={}):
    """Tráfico del nodo sin cortafuegos en Proxmox; y router, Internet y DNS sin OPNsense."""
    text, out = "\n".join(lines), []
    nodes = list(dict.fromkeys(re.findall(r'recurso="node/([\w.-]+)"', text)))
    if nodes and not re.search(r'nombre="[^"]*(?:opnsense|pfsense)', text, re.I):
        try:
            rows = proxmox("/nodes/" + nodes[0] + "/rrddata?timeframe=hour&cf=AVERAGE")
            row = [r for r in rows if r.get("netin") is not None and r.get("netout") is not None][-1]
            out += ['infra_nodo_red{sentido="%s"} %s' % (k[3:], float(row[k])) for k in ("netin", "netout")]
        except Exception as error:
            print("trafico del nodo", type(error).__name__, flush=True)
    if (config / "opnsense.json").exists():
        return out
    if nodes and time.time() - known.get("at", 0) > (3600 if known.get("router") else 300):
        known["at"] = time.time()
        try:
            router = next((str(ipaddress.IPv4Address(i["gateway"])) for node in nodes
                           for i in proxmox("/nodes/" + node + "/network") if i.get("gateway") and i.get("active")), "")
            # Uno que nunca contesta no se puede dar por caído: solo se sabe que va cuando hay Internet.
            known.update(router=router, habla=bool(router) and contesta(router, 443, 80, 53, rechazo=True))
        except Exception as error:
            print("router", type(error).__name__, flush=True)
    internet = any(contesta(ip, 443) for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"))
    if known.get("router"):
        up = internet or contesta(known["router"], 443, 80, 53, rechazo=True)
        if up or known.get("habla"):
            out.append('infra_gateway{nombre="Router",ip="%s"} %d' % (known["router"], up))
    try:
        socket.getaddrinfo("example.com", 443)
        dns = True
    except OSError:
        dns = False
    return out + ['infra_gateway{nombre="Internet"} %d' % internet, 'infra_gateway{nombre="DNS"} %d' % dns]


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
    if 'def salidas(' not in source:
        source = source.replace('def external():', SALIDAS + 'def external():', 1)
        source = source.replace('lines + ip_publica()', 'lines + ip_publica() + salidas(lines)', 1)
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
            unit='%', since='24h', marcas=True)),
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
            since='7d', rango=True, icon='shield', marcas=True)),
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
            cifra('Respondidos por tus webs', de('Respondidos por tus webs'), alert='bad', icon='alert'),
            cifra('Buscando secretos', de('Buscando secretos'), alert='warn', icon='alert'),
            cifra('Frente al día anterior', de('Frente al día anterior'), unit='%', signo=True))),
        ('horas', 0, 5, 24, 9, curva('Bloqueos por hora', (de('Cuándo  /  Bloqueos por hora'), ''),
            nombre=['accion'], icon='shield',
            traduce={'block': 'Bloqueados', 'managed_challenge': 'Desafío', 'js_challenge': 'Desafío JS', 'challenge': 'Desafío',
                      'respondida': 'La web respondió', 'rechazada': 'La web lo rechazó'})),
        ('dominios', 0, 14, 8, 11, barras('Dominios más atacados', de('Dominios  /  Más atacados'),
            nombre=['web'], icon='globe')),
        ('rutas', 8, 14, 8, 11, barras('Qué buscan', de('Rutas  /  Qué buscan'), nombre=['ruta'], icon='code')),
        ('ips', 16, 14, 8, 11, barras('IP más insistentes', de('IP  /  Más insistentes'), nombre=['ip'],
            icon='link'))],
}
# El panel 08 no lleva «Panorama»: su «Hoy» ya cuenta lo mismo, y encima va el cuaderno de Atalaya.
# pestaña: (hoja que escribe bot/cuaderno.py, alto)
CUADERNO = {'Hoy': ('hoy', 12), 'Investigaciones': ('investigaciones', 25), 'Autorreparación': ('reparacion', 27),
            'Aprendizaje': ('aprendizaje', 23)}
HOJA = 'hoja-do-not-chunk'
BOOT_CUADERNO = """
const v = context.panelData || {}, D = h.read(v.series);
const caja = context.element;
if (v.state !== 'Loading' || D[HOJA]) {
  const memos = window.atalayaFilas = window.atalayaFilas || {}, turno = caja.turno = (caja.turno || 0) + 1;
  const pinta = D => {
    context.element.innerHTML = v.state === 'Error' && !D[HOJA] ? '<div class="at"><div class="card fill">' + h.empty('No se pudo consultar', 'Revisa Loki en el CT de monitorización.') + '</div></div>' : render(D);
    atender(context.element);
  };
  // La lista de investigaciones se pide aparte: mientras llega sigue la anterior, y la que se adelanta no pisa a la nueva.
  juntarFilas(v.state === 'Error' ? {} : D, pedirLote, memos[CFG.parte] = memos[CFG.parte] || {})
    .then(D => { if (caja.turno === turno) pinta(D); });
}
context.element.style.height = '100%';
"""


BOOT_APLICABLES = BOOT_CUADERNO.replace('atender(context.element);', "atenderAplicables(context.element, leerHoja(D, 'aplicables'));")


def aplicables(doc, todo):
    """Seguridad › Nos afecta: la segunda perspectiva, en una pestaña suya. Las demás no cambian."""
    asked = logs(HOJA, '{job="infra_atalaya", tipo="aplicables"}', 12)      # la hoja puede venir en varias líneas
    code = 'const CFG = %s;\n' % json.dumps({'tipo': 'cuaderno', 'ref': HOJA, 'parte': 'aplicables'})
    doc['spec']['elements']['atalaya-aplicables'] = envuelve(950, [query(asked, todo)], {'timeFrom': '24h', 'hideTimeOverride': True},
                                                             code + ''.join(map(ui, ('base.js', 'pulso.js', 'cuaderno.js', 'aplicables.js', 'cuaderno-pc.js'))) + BOOT_APLICABLES,
                                                             mas=ui('cuaderno.css'))
    doc['spec']['layout']['spec']['tabs'].insert(1, {'kind': 'TabsLayoutTab', 'spec': {'title': 'Nos afecta', 'layout': {
        'kind': 'GridLayout', 'spec': {'items': [{'kind': 'GridLayoutItem', 'spec': {
            'x': 0, 'y': 0, 'width': 24, 'height': 25, 'element': {'kind': 'ElementReference', 'name': 'atalaya-aplicables'}}}]}}}})
    return doc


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
    if block.get('marcas'):
        queries.append(query(MARCAS, todo))
    timing = {'maxDataPoints': 120}
    if block.get('since'):
        timing.update(timeFrom=block['since'], hideTimeOverride=True)
    code = 'const CFG = %s;\n' % json.dumps(cfg, ensure_ascii=False)
    return envuelve(number, queries, timing, code + ui('base.js') + ui('panorama.js') + BOOT)


def cuaderno(doc, todo):
    """El panel 08: el cuaderno encima de «Hoy» y tres pestañas suyas detrás."""
    spec = doc['spec']
    tabs = spec['layout']['spec']['tabs']
    head = panel(930, 'cabecera', todo)
    options = head['spec']['vizConfig']['spec']['options']
    options['afterRender'] = "const PAGE = 'infra-agentes';\n" + options['afterRender']
    cell = lambda key, y, height: {'kind': 'GridLayoutItem', 'spec': {
        'x': 0, 'y': y, 'width': 24, 'height': height, 'element': {'kind': 'ElementReference', 'name': key}}}
    spec['elements']['atalaya-cabecera'] = head
    new = []
    for number, (title, (sheet, height)) in enumerate(CUADERNO.items()):
        key, asked = 'atalaya-' + sheet, logs(HOJA, '{job="infra_atalaya", tipo="%s"}' % sheet, 5 if sheet == 'investigaciones' else 1)     # con varios índices queda uno entero al que volver
        code = 'const CFG = %s;\n' % json.dumps({'tipo': 'cuaderno', 'ref': HOJA, 'parte': sheet})
        spec['elements'][key] = envuelve(931 + number, [query(asked, todo)], {'timeFrom': '24h', 'hideTimeOverride': True},
                                         code + ui('base.js') + ui('pulso.js') + ui('cuaderno.js') + ui('cuaderno-pc.js') + BOOT_CUADERNO,
                                         mas=ui('cuaderno.css'))
        if title == 'Hoy':
            items = tabs[0]['spec']['layout']['spec']['items']
            for item in items:
                item['spec']['y'] += 2 + height
            items[:0] = [cell('atalaya-cabecera', 0, 2), cell(key, 2, height)]
        else:
            new.append({'kind': 'TabsLayoutTab', 'spec': {'title': title, 'layout': {
                'kind': 'GridLayout', 'spec': {'items': [cell(key, 0, height)]}}}})
    tabs[1:1] = new
    spec['links'] = []
    return doc


def panorama(doc, uid, todo='vector(0) > 0'):
    """La primera pestaña de cada página: «Panorama» o, en la de Agentes, el cuaderno."""
    if uid == 'infra-agentes':
        return cuaderno(doc, todo)
    done = delante(doc, uid, PAGINAS[uid], todo)
    return aplicables(done, todo) if uid == 'infra-seguridad' else done


def delante(doc, uid, blocks, todo='vector(0) > 0'):
    """Añade «Panorama» delante. Las pestañas que había se quedan como estaban."""
    spec = doc['spec']
    cells = []

    def place(key, x, y, width, height, element):
        spec['elements'][key] = element
        cells.append({'kind': 'GridLayoutItem', 'spec': {
            'x': x, 'y': y, 'width': width, 'height': height,
            'element': {'kind': 'ElementReference', 'name': key}}})

    blocks = [(name, x, y, width, height, pagina(spec, block, todo, 931 + number))
              for number, (name, x, y, width, height, block) in enumerate(blocks)]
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


# ---- Vista móvil: un panel por sección, con las mismas subpestañas que el de PC ----

SOLO_MOVIL = 'infra-movil'
CUADERNO_MOVIL = '"tipo": "cuaderno"'
# Cada panel nativo del PC tiene su bloque en atalaya-ui/nativo.js. Lo que no esté aquí es un error al
# generar, no un hueco en el teléfono.
NATIVOS = {'stat': 'cifra', 'table': 'tabla', 'timeseries': 'lineas', 'state-timeline': 'estados', 'logs': 'registro',
           'gauge': 'medidor', 'barchart': 'columnas', 'piechart': 'tarta', 'geomap': 'mapa'}
CAMBIOS = ('organize', 'filterFieldsByName', 'convertFieldType', 'sortBy', 'seriesToRows', 'merge', 'labelsToFields',
           'extractFields')
OPCIONES = ('sortBy', 'textMode', 'graphMode', 'reduceOptions', 'xField')
CONFIG = re.compile(r'^const CFG = (.*);$', re.M)
FIJOS = {'24h': 'últimas 24 h', '7d': 'últimos 7 días', '14d': 'últimos 14 días', '30d': 'últimos 30 días'}
BOOT_MOVIL = """
const datos = context.panelData || {}, series = h.frescas(datos.series);
const failed = datos.state === 'Error', espera = datos.state === 'Loading', nada = !series.length;
const navegador = typeof window !== 'undefined', D = h.read(series), url = navegador ? window.location.search : '';
// La hora es la de los últimos datos que llegaron: mientras se piden otros, o si fallan, sigue la anterior.
const reloj = navegador ? window.atalayaMovil = window.atalayaMovil || {} : {}, sitio = PAGE + VISTA;
reloj.horas = reloj.horas || {};
if (!failed && !espera && !nada) reloj.horas[sitio] = new Date().toLocaleTimeString('es-ES', {hour: '2-digit', minute: '2-digit'});
reloj.llega = nada ? espera ? 'espera' : 'nada' : failed ? 'fallo' : espera ? 'parte' : 'datos';
const pintar = D => {
return montar(context, armazon(D, nada && (failed || espera)
  ? (espera ? '<section class="card hueso"><span>Cargando…</span></section><section class="card hueso"></section>'
    : '<section class="card">' + h.empty('No se pudo consultar', 'Revisa el colector y Prometheus en el CT de monitorización.') + '</section>')
  : (failed ? '<p class="card aviso">' + ico('aviso') + 'Una parte de los datos no se ha podido consultar</p>' : '') + render(D, h, series, espera, url),
  PERIODO && (((context.grafana.timeRange || {}).raw || {}).from || PERIODO), espera && nada, url, reloj.horas[sitio] || ''));
};
const casos = typeof BLOQUES !== 'undefined' && BLOQUES.find(b => (b.cfg || {}).parte === 'investigaciones');
if (!casos || !navegador) return pintar(D);
const caja = context.element, turno = caja.turno = (caja.turno || 0) + 1;
return juntarFilas({[HOJA]: D[casos.cfg.ref]}, pedirLote, window.atalayaFilasMovil = window.atalayaFilasMovil || {})
  .then(d => { if (caja.turno === turno) pintar(d[HOJA] ? {...D, [casos.cfg.ref]: d[HOJA]} : D); });
"""


def movil_resumen(bloqueos, esperan):
    """Resumen › Ahora: lo que enseñan los seis paneles de la portada, sin preguntar nada dos veces."""
    loki = lambda ref, expr: (ref, expr, 'loki', {'queryType': 'instant'})
    portada_pc = {}
    for *_, queries in PANELS.values():
        for item in queries:
            portada_pc.setdefault(item[0], item)
    # En la portada «up» es la disponibilidad en las tarjetas y el estado de cada web en el mapa.
    portada_pc['up'] = now('up', UPTIME % '')
    for ref in ('pcpu', 'pmem', 'docker', 'gw'):       # el uso de cada equipo está en su sección; el resto se repite
        portada_pc.pop(ref, None)
    return list(portada_pc.values()) + [
        loki('cf', bloqueos), loki('esperan', esperan)]


def movil_bloques(spec, cells, take):
    """Los paneles de una pestaña del PC, listos para atalaya-ui/nativo.js."""
    where = {spec['elements'][item['spec']['element']['name']]['spec']['id']: tab['spec']['title']
             for tab in spec['layout']['spec']['tabs'] for item in tab['spec']['layout']['spec']['items']}
    blocks = []
    for cell in sorted(cells, key=lambda c: (c['y'], c['x'])):
        name = cell['element']['name']
        source = spec['elements'][name]['spec']
        if name == 'atalaya-cabecera':              # el móvil tiene la suya
            continue
        group, title = source['vizConfig']['group'], re.sub(r'\s+/\s+', ' · ', source['title'])
        data, view = source['data']['spec'], source['vizConfig']['spec']
        refs = [[take(q), q['spec']['refId']] for q in data['queries'] if not q['spec'].get('hidden') and not q['spec']['refId'].endswith(YA)]
        own = CONFIG.search(view['options'].get('afterRender', '')) if group == PLUGIN else None
        if own:
            blocks.append(movil_panorama(json.loads(own[1]), {ref: mine for mine, ref in refs}))
            continue
        changes = [(t.get('group') or t.get('kind'), t['spec'].get('options', {})) for t in data['transformations']]
        strange = [kind for kind, _ in changes if kind not in CAMBIOS]
        if group not in NATIVOS or strange:
            raise ValueError(f'«{title or name}»: la vista móvil no sabe dibujar {", ".join(strange) or group}.')
        block = {'tipo': NATIVOS[group], 'titulo': title, 'refs': refs, 'cambios': changes,
                 'def': view['fieldConfig']['defaults'], 'ov': view['fieldConfig']['overrides'],
                 'op': {k: v for k, v in view['options'].items() if k in OPCIONES},
                 'desc': source.get('description') or '', 'enlaces': source.get('links') or []}
        text = json.dumps(block, ensure_ascii=False)
        if len(refs) == 1:      # con una sola consulta, Loki y Prometheus no llaman igual al número
            text = re.sub(r'"Value #\w+"', '"Value"', text)
        # Un enlace a un panel suelto del PC va a la subpestaña del móvil donde está.
        text = re.sub(r'viewPanel=(\d+)', lambda m: 'dtab=' + quote(where.get(int(m[1]), '')), text)
        blocks.append(json.loads(text))
    return blocks


def movil_equipos(blocks, take):
    """Equipos › Panorama: todos en una lista que se ordena por CPU, RAM, disco o estado."""
    pide = lambda item: take(query(item, ''), item[0])
    for item in (now('h_doc', 'infra_docker'), now('h_web', 'min by(web) (probe_success)'), now('web', 'infra_web'),
                 now('pve', 'infra_pve_status'), now('disco', 'max by(equipo) (infra_disk)'),
                 over('cpue', 'max by(nombre) (100 * infra_pve_cpu{recurso=~"lxc/.+"})'),
                 over('rame', '100 * max by(nombre) (infra_pve_mem{recurso=~"lxc/.+"} / infra_pve_maxmem{recurso=~"lxc/.+"})')):
        pide(item)
    cards = blocks[0]['cfg'].get('cards', [])
    return [{'tipo': 'equipos', 'titulo': 'En línea', 'cfg': {'cards': [
        card for card in cards if card['label'] in ('Contenedores', 'Servicios fallidos', 'Reinicios')]}}]


def movil_seguridad(blocks, take):
    """Seguridad › Panorama: los críticos, qué hacer primero y el reparto por gravedad."""
    first, *rest = blocks
    if len(first['cfg'].get('cards', [])) != 6:         # a este panel del PC le falta alguna cifra: se dibuja como las demás
        return blocks
    evolucion = next((b['cfg']['series'][0][0] for b in rest if b['cfg']['tipo'] == 'curva'), '')
    gravedad = take(query(now('gravedad', 'sum by(prioridad) (infra_cve_total{equipo=~"$equipo",objetivo=~"$objetivo"})'), ''), 'gravedad')
    return [dict(first, tipo='seguridad', evolucion=evolucion, gravedad=gravedad),
            *sorted(rest, key=lambda b: not b['titulo'].startswith('Críticos'))]


PORTADAS = {'infra-servicios': movil_equipos, 'infra-seguridad': movil_seguridad}


def movil_panorama(cfg, mine):
    """Un bloque de «Panorama», con sus consultas llamadas como en el panel del móvil."""
    if 'ref' in cfg:
        cfg['ref'] = mine.get(cfg['ref'])
    if 'refs' in cfg:
        cfg['refs'] = [mine[ref] for ref in cfg['refs']]
    for card in cfg.get('cards', []):
        card['ref'] = mine[card['ref']]
    for key in ('series', 'items'):
        if key in cfg:
            cfg[key] = [[mine[ref], label] for ref, label in cfg[key]]
    return {'tipo': 'panorama', 'titulo': cfg.get('titulo', ''), 'cfg': cfg}


def movil_tiempo(sources, start):
    """(opciones del panel, periodo que se elige, texto si no se elige).

    El PC tiene un periodo por panel y el móvil un panel por subpestaña: manda lo que se lee contra el tiempo."""
    strong = weak = False
    since, every = [], []
    size = lambda text: int(text[:-1]) * {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}[text[-1]]
    for source in sources:
        data, options = source['data']['spec'], source['vizConfig']['spec']['options']
        own = CONFIG.search(options.get('afterRender', ''))
        kind = json.loads(own[1])['tipo'] if own else source['vizConfig']['group']
        asked = [q['spec']['query']['spec'] for q in data['queries']]
        ranged = any(q.get('range') or q.get('queryType') == 'range' or 'instant' not in q and 'queryType' not in q for q in asked)
        if data['queryOptions'].get('interval'):
            every.append(data['queryOptions']['interval'])
        if data['queryOptions'].get('timeFrom'):
            since.append(data['queryOptions']['timeFrom'])
        elif ranged and kind not in ('stat', 'gauge', 'cifras') or any('$__range' in q.get('expr', '') for q in asked):
            strong = True
        elif ranged:
            weak = True                              # solo una línea de fondo en una cifra
    timing = {'maxDataPoints': 300 if every else 90}
    if every:
        timing['interval'] = max(every, key=size)
    if strong or weak and not since:
        return timing, start, ''
    if since:
        longest = max(since, key=size)
        timing.update(timeFrom=longest, hideTimeOverride=True)
        return timing, None, FIJOS.get(longest, 'últimos ' + longest)
    return timing, None, 'ahora'


def movil_filtros(spec, queries, take):
    """Los filtros del PC que usa esta subpestaña y de dónde salen sus opciones."""
    text = json.dumps([q['spec']['query']['spec'].get('expr', '') for q in queries])
    used = set(re.findall(r'\$\{?(\w+)', text))
    filters = []
    for variable in spec.get('variables', []):
        own = variable['spec']
        name = own['name']
        if name not in used:
            continue
        item = {'name': name, 'label': own.get('label') or name.capitalize(), 'def': (own.get('current') or {}).get('value', '')}
        if variable['kind'] == 'TextVariable':
            filters.append(dict(item, texto=True))
            continue
        options = [[o['value'], o['text']] for o in own.get('options') or [] if o['value'] != '$__all']
        if variable['kind'] == 'QueryVariable':
            asked = own['query']['spec'].get('query', '')
            labels = re.fullmatch(r'label_values\((.+),\s*(\w+)\)', asked, re.S)
            if labels:
                ref = 'v_' + name
                item['de'] = [take(query(now(ref, f'count by({labels[2]}) ({labels[1]})'), ''), ref), labels[2], labels[2]]
            elif 'by(equipo,maquina)' in asked:        # la cabecera ya pregunta las fichas
                item['de'] = ['ficha', 'equipo', 'maquina']
            else:
                raise ValueError(f'«{name}»: la vista móvil no sabe qué opciones tiene este filtro.')
        elif not options:
            options = [[value.strip(), label.strip()] for label, _, value in
                       (part.partition(' : ') for part in own['query'].split(','))]
        if own.get('includeAll'):
            options.insert(0, ['$__all', 'Todos'])
        filters.append(dict(item, opciones=options))
    return filters


def movil(doc, todo='vector(0) > 0', bloqueos='vector(0)', esperan='vector(0)'):
    """La vista de teléfono de un panel de PC ya terminado. No lo cambia: lee sus pestañas y consultas."""
    spec, uid = doc['spec'], doc['metadata']['name']
    tabs = spec['layout']['spec']['tabs']
    titles = [tab['spec']['title'] for tab in tabs]
    elements, pages = {}, []
    for number, tab in enumerate(tabs):
        title, queries, known = tab['spec']['title'], [], {}

        def take(source, ref=None):
            key = json.dumps(source['spec']['query'], sort_keys=True)
            if key not in known:
                asked = source['spec']['query']
                # Grafana trocea por días las consultas de Loki con histórico y las pide en fila, salvo que se llamen así.
                history = asked.get('group') == 'loki' and asked['spec'].get('queryType') != 'instant'
                known[key] = ref or 'q%d%s' % (len(queries), '-do-not-chunk' if history else '')
                queries.append({'kind': 'PanelQuery', 'spec': dict(source['spec'], refId=known[key], hidden=False)})
            return known[key]

        front = uid == 'infra-inicio' and title == 'Ahora'
        wanted = movil_resumen(bloqueos, esperan) if front else PANELS['cabecera'][-1]
        for item in wanted:
            take(query(item, todo), item[0])
        code, filters = ui('movil.js'), []
        timing, period, fixed = {'maxDataPoints': 90, 'timeFrom': '24h', 'hideTimeOverride': True}, None, FIJOS['24h']
        if not front:
            cells = [item['spec'] for item in tab['spec']['layout']['spec']['items']]
            blocks = movil_bloques(spec, cells, take)
            own = PORTADAS.get(uid) if title == 'Panorama' and blocks and blocks[0]['tipo'] == 'panorama' else None
            if own:
                blocks = own(blocks, take)
                used = set(re.findall(r'"(q\d+[\w-]*)"', json.dumps(blocks)))
                queries[:] = [q for q in queries if q['spec']['refId'] in used or not re.fullmatch(r'q\d+[\w-]*', q['spec']['refId'])]
            filters = movil_filtros(spec, queries, take)
            timing, period, fixed = movil_tiempo([spec['elements'][c['element']['name']]['spec'] for c in cells
                                                  if c['element']['name'] != 'atalaya-cabecera'], spec['timeSettings']['from'])
            if own is movil_equipos:                    # la línea de cada equipo es su último día
                timing, period, fixed = {'maxDataPoints': 60, 'timeFrom': '24h', 'hideTimeOverride': True}, None, FIJOS['24h']
            elif blocks and all((b.get('cfg') or {}).get('tipo') == 'cuaderno' for b in blocks):
                fixed = 'ahora'                         # se lee la última hoja, no 24 horas
            elif own:                                   # la evolución se elige; en el PC es fija
                timing, period, fixed = {'maxDataPoints': 60}, spec['timeSettings']['from'], ''
            code = ('const BLOQUES = %s;\n' % json.dumps(blocks, ensure_ascii=False)
                    + ui('nativo.js') + (ui('cuaderno.js') + ui('aplicables.js') + ui('cuaderno-movil.js') if CUADERNO_MOVIL in json.dumps(blocks) else ''))
        head = ('const PAGE = %s, VISTA = %s, VISTAS = %s, PERIODO = %s;\nconst FIJO = %s, FILTROS = %s;\n' % tuple(
            json.dumps(v, ensure_ascii=False) for v in (uid, title, titles, period, fixed, filters)))
        name = 'atalaya-movil-%d' % number
        elements[name] = envuelve(960 + number, queries, timing,
                                  head + ui('base.js') + ui('pulso.js') + ui('tactil.js') + ui('armazon.js') + code + BOOT_MOVIL, movil=True,
                                  mas=ui('cuaderno-movil.css') if ui('cuaderno-movil.js') in code else '')
        pages.append({'kind': 'TabsLayoutTab', 'spec': {'title': title, 'layout': {'kind': 'AutoGridLayout', 'spec': {
            'maxColumnCount': 1, 'columnWidthMode': 'custom', 'columnWidth': 280, 'rowHeightMode': 'custom', 'rowHeight': 320,
            'fillScreen': True, 'items': [{'kind': 'AutoGridLayoutItem', 'spec': {
                'element': {'kind': 'ElementReference', 'name': name}}}]}}}})
    return {'apiVersion': 'dashboard.grafana.app/v2', 'kind': 'Dashboard',
            'metadata': {'name': uid.replace('infra-inicio', 'infra').replace('infra', SOLO_MOVIL, 1)},
            'spec': {
                'title': spec.get('title', 'Atalaya') + ' · Móvil', 'tags': ['infraestructura'], 'links': [], 'annotations': [],
                'editable': True, 'preload': False, 'cursorSync': 'Off',
                'variables': [dict(v, spec=dict(v['spec'], hide='hideVariable')) for v in spec.get('variables', [])],
                'timeSettings': dict(spec['timeSettings'], autoRefresh=REFRESCO, autoRefreshIntervals=['30s', '1m', '5m'], hideTimepicker=True),
                'elements': elements, 'layout': {'kind': 'TabsLayout', 'spec': {'tabs': pages}}}}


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
        if not CASA['npm']:                            # sin proxy no hay webs que vigilar
            if name == 'servicios':
                continue
            top = PANELS['servicios'][1] if name == 'actividad' else top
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
