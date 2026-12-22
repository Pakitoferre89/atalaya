import importlib.util
import io
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('atalaya_ui', ROOT / 'grafana-atalaya.py')
atalaya = importlib.util.module_from_spec(spec)
spec.loader.exec_module(atalaya)


def serie(value=1, values=None, ts=None, lines=None, **labels):
    return {'l': labels, 'v': value, 'vs': values or [value], 'ts': ts or [0], 'lines': lines or []}


def render(name, data):
    """Ejecuta en node el dibujo de un panel, igual que lo hace el navegador."""
    code = (atalaya.ui('base.js') + atalaya.ui(name + '.js')
            + '\nprocess.stdout.write(render(JSON.parse(require("fs").readFileSync(0)), h));')
    done = subprocess.run(['node', '-e', code], input=json.dumps(data), text=True,
                          encoding='utf-8', capture_output=True)
    if done.returncode:
        raise AssertionError(done.stderr)
    return done.stdout


HOSTS = [serie(equipo='ct-108', maquina='Reservas', ip='198.51.100.11', estado='En línea'),
         serie(equipo='npm', maquina='proxy', ip='192.0.2.13', estado='En línea'),
         serie(equipo='ct-113', maquina='prueba', ip='192.0.2.166', estado='Sin señal')]
MAPA = {
    'ficha': HOSTS,
    'pve': [serie(1, nombre='Reservas', recurso='lxc/108'), serie(0, nombre='Viejo', recurso='lxc/104'),
            serie(1, nombre='node/pve', recurso='node/pve'), serie(1, nombre='OPNsense', recurso='qemu/200')],
    'docker': [serie(contenedor='db', equipo='ct-108', estado='running', salud='healthy')],
    'web': [serie(web='reservas.example', destino='198.51.100.11:80'),
            serie(web='fuera.example', destino='198.51.100.99:80')],
    'up': [serie(1, web='reservas.example'), serie(0, web='fuera.example')],
    'gw': [serie(1, nombre='WAN')],
}


class Mapa(unittest.TestCase):
    def test_la_carga_del_nodo_no_se_repite_en_el_mapa(self):
        out = render('mapa', dict(MAPA, ncpu=[serie(21)], nmem=[serie(36)]))
        self.assertNotIn('21%', out)

    def test_los_equipos_se_agrupan_por_la_subred_de_su_ip(self):
        out = render('mapa', MAPA)
        self.assertLess(out.index('192.0.2.x'), out.index('198.51.100.x'))
        red30 = out[out.index('198.51.100.x'):]
        self.assertIn('Reservas', red30)
        self.assertNotIn('prueba', red30)

    def test_cada_web_va_en_el_equipo_de_su_destino(self):
        out = render('mapa', MAPA)
        tarjeta = out[out.index('data-host="ct-108"'):]
        self.assertIn('reservas.example', tarjeta[:tarjeta.index('</a>')])

    def test_un_destino_sin_ficha_se_ensena_sin_inventar_el_equipo(self):
        out = render('mapa', MAPA)
        self.assertIn('198.51.100.99', out)
        self.assertIn('sin ficha', out)

    def test_apagados_y_sin_senal_no_parecen_sanos(self):
        out = render('mapa', MAPA)
        self.assertRegex(out, r'class="host bad"[^>]*data-host="ct-113"')
        self.assertIn('Viejo', out)
        self.assertIn('apagado', out)

    def test_lo_que_llega_de_fuera_se_escapa(self):
        datos = dict(MAPA, ficha=[serie(equipo='x', maquina='<img src=x onerror=1>', ip='10.0.0.1',
                                        estado='En línea')])
        out = render('mapa', datos)
        self.assertNotIn('<img', out)
        self.assertIn('&lt;img', out)

    def test_sin_datos_dice_que_falta(self):
        self.assertIn('Sin fichas de equipos', render('mapa', {}))


class Cabecera(unittest.TestCase):
    def test_sin_incidencias(self):
        self.assertIn('Todo operativo', render('cabecera', {'todo': [], 'ficha': HOSTS[:2]}))

    def test_con_incidencias_las_cuenta(self):
        datos = {'todo': [serie(2, que='Caído', donde='a'), serie(1, que='Disco', donde='b')],
                 'ficha': HOSTS}
        self.assertIn('2 incidencias activas', render('cabecera', datos))

    def aviso(self, *todo):
        return render('cabecera', {'todo': [serie(2, que=q, donde=d) for q, d in todo], 'ficha': HOSTS})

    def test_una_incidencia_de_un_equipo_lleva_a_su_ficha(self):
        out = self.aviso(('El equipo no informa', 'prueba'))
        self.assertIn('<a class="verdict bad" href="/d/infra-servicios?var-equipo=ct-113"', out)

    def test_cada_clase_de_incidencia_lleva_a_su_sitio(self):
        for que, donde, url in (
                ('Parches sin aplicar', 'proxy', '/d/infra-seguridad'),
                ('Nginx no responde', 'NginxSinEstado', '/d/infra-npm'),
                ('Web o servicio inaccesible', 'fuera.example', '/d/infra-inicio?dtab=Detalle'),
                ('CPU muy alta', 'desconocido', '/d/infra-inicio?dtab=Detalle')):
            self.assertIn(f'href="{url}"', self.aviso((que, donde)).split('</nav>')[1], que)

    def test_varias_incidencias_llevan_a_la_lista(self):
        out = self.aviso(('El equipo no informa', 'prueba'), ('CPU muy alta', 'proxy'))
        self.assertIn('<a class="verdict bad" href="/d/infra-inicio?dtab=Detalle"', out)

    def test_sin_incidencias_no_hay_nada_que_pulsar(self):
        self.assertIn('<div class="verdict good"', render('cabecera', {'ficha': HOSTS[:2]}))

    def test_sin_datos_no_presume_de_salud(self):
        out = render('cabecera', {})
        self.assertNotIn('Todo operativo', out)
        self.assertIn('Sin datos', out)


KPI = {'h_web': [serie(1, web='a'), serie(0, web='b')], 'h_host': [serie(1), serie(1)],
       'h_doc': [serie(estado='running', salud='-'), serie(estado='exited', salud='-')],
       'h_gw': [serie(1, nombre='WAN')], 'up': [serie(99.5)], 'prev': [serie(99.0)],
       'cve': [serie(12)], 'cve7': [serie(10)], 'ip': []}


class Tarjetas(unittest.TestCase):
    def test_salud_es_la_parte_de_comprobaciones_en_verde(self):
        out = render('kpi', KPI)
        self.assertIn('data-salud="71"', out)          # 5 de 7
        self.assertIn('5 de 7 comprobaciones', out)

    def test_el_anillo_lleva_el_color_del_estado(self):
        # como atributo lo pisaría la hoja de estilo y el anillo saldría apagado
        self.assertIn('style="stroke:#f0555d"', render('kpi', KPI))

    def test_compara_con_el_periodo_anterior(self):
        out = render('kpi', KPI)
        self.assertIn('+0,50 pts', out)
        self.assertIn('+2 en 7 días', out)

    def test_ip_publica_sin_configurar(self):
        self.assertIn('Sin configurar', render('kpi', KPI))
        self.assertIn('203.0.113.7', render('kpi', dict(KPI, ip=[serie(ip='203.0.113.7')])))


class SinDatos(unittest.TestCase):
    """Que no llegue nada no significa que vaya bien: operativo, caído y sin datos son tres cosas."""

    def tone(self, text, out):
        return re.search(rf'class="delta ([a-z]+)">[^<]*{text}', out)[1]

    def test_without_webs_it_does_not_say_that_all_respond(self):
        out = render('kpi', dict(KPI, h_web=[]))
        self.assertNotIn('Todos los trayectos responden', out)
        self.assertEqual(self.tone('Sin datos de webs', out), 'idle')

    def test_the_other_two_states_stay(self):
        self.assertEqual(self.tone('Todos los trayectos', render('kpi', dict(KPI, h_web=[serie(1, web='a')]))), 'good')
        self.assertEqual(self.tone('Hay webs sin respuesta', render('kpi', dict(KPI, h_web=[serie(0, web='a')]))), 'bad')

    def test_no_card_is_green_without_data(self):
        out = render('kpi', {})
        self.assertNotIn('delta good', out)
        self.assertNotIn('NaN', out)

    def test_nothing_to_attend_needs_the_collector_to_answer(self):
        self.assertNotIn('Nada que atender', render('lateral', {}))
        self.assertIn('Nada que atender', render('lateral', dict(cpur=[serie(3)])))


class Resto(unittest.TestCase):
    def test_disponibilidad_marca_los_tramos_caidos(self):
        datos = {'hist': [serie(web='a', values=[1, 1, 0, 1], ts=[0, 60000, 120000, 180000])],
                 'lat': [serie(0.076, web='a')], 'up24': [serie(75, web='a')], 'cert': [serie(52.4, web='a')]}
        out = render('servicios', datos)
        self.assertEqual(out.count('class="seg bad"'), 1)
        self.assertIn('76 ms', out)
        self.assertIn('75,00 %', out)

    def test_actividad_ordena_y_no_repite(self):
        lineas = [json.dumps({'tipo': 'codigo', 'repo': 'tienda', 'sin_desplegar': 1, 'hora': 100}),
                  json.dumps({'tipo': 'codigo', 'repo': 'tienda', 'sin_desplegar': 3, 'hora': 200}),
                  json.dumps({'tipo': 'ejecucion', 'agente': 'repaso', 'fallos': 0, 'duracion': 12, 'hora': 300})]
        out = render('actividad', {'log': [serie(lines=lineas)]})
        self.assertEqual(out.count('tienda'), 1)
        self.assertIn('3 cambios', out)
        self.assertLess(out.index('repaso'), out.index('tienda'))

    def test_con_muchos_avisos_deja_sitio_a_los_agentes(self):
        todo = [serie(2, que=f'aviso{i}', donde='x') for i in range(4)]
        out = render('lateral', {'todo': todo})
        self.assertNotIn('aviso2', out)
        self.assertIn('y 2 más', out)

    def test_lateral_sin_nada_que_atender(self):
        self.assertIn('Nada que atender', render('lateral', {'todo': [], 'cpur': [serie(3)]}))


def viejo():
    cell = lambda n: {'kind': 'GridLayoutItem', 'spec': {
        'x': 0, 'y': 0, 'width': 24, 'height': 4, 'element': {'kind': 'ElementReference', 'name': n}}}
    tab = lambda title, names: {'kind': 'TabsLayoutTab', 'spec': {'title': title, 'layout': {
        'kind': 'GridLayout', 'spec': {'items': [cell(n) for n in names]}}}}
    return {'apiVersion': 'dashboard.grafana.app/v2', 'metadata': {'name': 'infra-inicio'},
            'spec': {'elements': {'panel-1': {'n': 1}, 'panel-2': {'n': 2}},
                     'layout': {'kind': 'TabsLayout', 'spec': {'tabs': [
                         tab('Ahora', ['panel-1']), tab('Detalle', ['panel-2'])]}}}}


class Lectura(unittest.TestCase):
    def test_una_tabla_de_loki_da_una_serie_por_fila(self):
        code = atalaya.ui('base.js') + """
        const tabla = {refId: 'a', fields: [{name: 'Time', type: 'time', values: [1, 1]},
          {name: 'web', type: 'string', values: ['uno', 'dos']},
          {name: 'Value #a', type: 'number', values: [5, 9]}]};
        process.stdout.write(JSON.stringify(h.read([tabla]).a.map(s => [s.l.web, s.v])));"""
        done = subprocess.run(['node', '-e', code], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(done.stdout), [['uno', 5], ['dos', 9]])

    def test_una_respuesta_vacia_no_cuenta_como_dato(self):
        code = atalaya.ui('base.js') + """
        const vacia = {refId: 'ip', fields: []};
        const sin = {refId: 'todo', fields: [{name: 'Value', type: 'number', values: []}]};
        process.stdout.write(JSON.stringify(h.read([vacia, sin])));"""
        done = subprocess.run(['node', '-e', code], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(done.stdout), {})

    def test_ciclo_y_propuesta_del_mismo_cambio_salen_una_vez(self):
        lineas = [json.dumps({'tipo': 'ciclo', 'repo': 'club', 'url': 'u', 'paso': 3, 'hora': 200}),
                  json.dumps({'tipo': 'propuesta', 'repo': 'club', 'url': 'u', 'estado': 'desplegado', 'hora': 100})]
        out = render('actividad', {'log': [serie(lines=lineas)]})
        self.assertEqual(out.count('club'), 1)
        self.assertIn('Propuesta desplegada', out)


class Instalacion(unittest.TestCase):
    COLECTOR = 'import time, re, ipaddress, urllib.request\n\ndef external():\n    save(root / "api.prom", "\\n".join(lines) + "\\n")\n'

    def test_el_colector_publica_la_ip_y_no_se_parchea_dos_veces(self):
        new = atalaya.colector(self.COLECTOR)
        self.assertEqual(atalaya.colector(new), new)
        self.assertIn('lines + ip_publica()', new)
        space = {}
        exec(new, space)
        asked = []

        def fake(url, timeout):
            asked.append(url)
            return io.BytesIO(b'fl=1\nip=8.8.4.4\nts=2\n')

        with mock.patch.object(space['urllib'].request, 'urlopen', fake):
            self.assertEqual(space['ip_publica'](), ['infra_ip_publica{ip="8.8.4.4"} 1'])
            space['ip_publica']()
        self.assertEqual(len(asked), 1)                 # una vez por hora, no en cada vuelta

    def test_una_respuesta_rara_no_publica_nada(self):
        space = {}
        exec(atalaya.colector(self.COLECTOR), space)
        with mock.patch.object(space['urllib'].request, 'urlopen', lambda *a, **k: io.BytesIO(b'ip=192.0.2.1"}\n')):
            self.assertEqual(space['ip_publica'](), [])

    INVENTARIO = """import time, re, json, ipaddress, urllib.request

def metrics(reports, now):
    lines = ['informe ' + node for node in reports]
    for key in (config/'keys').glob('*.key'):
        lines.append('registrado ' + key.stem)
    for key in (config/'keys').glob('*.key'):
        lines.append('ficha ' + key.stem)
    return lines

def external():
    if name == "pve":
        for r in data["data"]:
            pass
    save(root / "api.prom", "\\n".join(lines) + "\\n")
"""

    def colector(self, temp, guests):
        """El colector ya parcheado, con agentes ct-108 (vivo), ct-113 (callado) y npm."""
        root, config = Path(temp), Path(temp) / 'conf'
        (config / 'keys').mkdir(parents=True)
        for node in ('ct-108', 'ct-113', 'npm'):
            (config / 'keys' / (node + '.key')).write_text('x')
        space = {'root': root, 'config': config, 'save': lambda p, s: p.write_text(s)}
        exec(atalaya.colector(self.INVENTARIO), space)
        if guests is not None:
            space['guardar_invitados'](guests)
        reports = {'ct-108': (1000, {'host': 'web'}), 'ct-113': (100, {'host': 'prueba'}), 'npm': (100, {})}
        return space['metrics'](reports, 1000)

    def test_un_contenedor_borrado_de_proxmox_deja_de_salir(self):
        with tempfile.TemporaryDirectory() as temp:
            out = self.colector(temp, [{'id': 'lxc/108'}, {'id': 'node/pve'}])
        self.assertFalse([line for line in out if 'ct-113' in line], out)
        for line in ('informe ct-108', 'ficha ct-108', 'registrado npm', 'informe npm'):
            self.assertIn(line, out)                   # npm no es un contenedor numerado

    def test_un_contenedor_apagado_sigue_saliendo(self):
        with tempfile.TemporaryDirectory() as temp:
            out = self.colector(temp, [{'id': 'lxc/108'}, {'id': 'lxc/113', 'name': 'Prueba', 'status': 'stopped'}])
        self.assertIn('ficha ct-113', out)

    def test_un_numero_reutilizado_por_otro_contenedor_no_resucita_al_borrado(self):
        with tempfile.TemporaryDirectory() as temp:
            out = self.colector(temp, [{'id': 'lxc/108', 'name': 'web'},
                                       {'id': 'lxc/113', 'name': 'sandbox-102'}])
        self.assertFalse([line for line in out if 'ct-113' in line], out)
        self.assertIn('ficha ct-108', out)

    def test_sin_respuesta_de_proxmox_no_se_oculta_nada(self):
        for guests in (None, [], [{'id': 'node/pve'}]):
            with tempfile.TemporaryDirectory() as temp:
                self.assertIn('ficha ct-113', self.colector(temp, guests), guests)

    def test_un_agente_que_sigue_informando_no_se_oculta(self):
        with tempfile.TemporaryDirectory() as temp:
            out = self.colector(temp, [{'id': 'lxc/999'}])
        self.assertIn('ficha ct-108', out)

    def test_el_colector_de_verdad_admite_el_parche_una_sola_vez(self):
        new = atalaya.colector(self.INVENTARIO)
        self.assertEqual(atalaya.colector(new), new)
        self.assertIn('guardar_invitados(data["data"])', new)

    def test_compose_pone_el_tema_y_quita_los_plugins_sin_firmar(self):
        old = ('    environment:\n      GF_USERS_DEFAULT_LANGUAGE: es-ES\n'
               '      GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS: local-infra-app\n')
        new = atalaya.compose(old)
        self.assertIn('      GF_USERS_DEFAULT_THEME: sapphiredusk\n', new)
        self.assertNotIn('UNSIGNED', new)
        self.assertEqual(atalaya.compose(new), new)


class Portada(unittest.TestCase):
    def setUp(self):
        self.doc = atalaya.portada(viejo())
        self.tabs = {t['spec']['title']: t['spec']['layout']['spec']['items']
                     for t in self.doc['spec']['layout']['spec']['tabs']}

    def test_no_se_pierde_ningun_panel(self):
        nombres = [i['spec']['element']['name'] for i in self.tabs['Detalle']]
        self.assertEqual(nombres, ['panel-1', 'panel-2'])
        self.assertEqual(self.doc['spec']['elements']['panel-2'], {'n': 2})

    def test_la_portada_cabe_y_no_se_solapa(self):
        cajas = [i['spec'] for i in self.tabs['Ahora']]
        celdas = [(x, y) for c in cajas for x in range(c['x'], c['x'] + c['width'])
                  for y in range(c['y'], c['y'] + c['height'])]
        self.assertEqual(len(celdas), len(set(celdas)))
        self.assertLessEqual(max(c['x'] + c['width'] for c in cajas), 24)
        mapa = next(c for c in cajas if c['element']['name'] == 'atalaya-mapa')
        self.assertLessEqual(mapa['y'] + mapa['height'], 20)
        self.assertGreaterEqual(mapa['width'] / 24, 0.65)

    def test_cada_panel_lleva_su_codigo_y_consultas(self):
        mapa = self.doc['spec']['elements']['atalaya-mapa']['spec']
        self.assertEqual(mapa['vizConfig']['group'], 'marcusolsson-dynamictext-panel')
        self.assertIn('function render', mapa['vizConfig']['spec']['options']['afterRender'])
        self.assertIn('ficha', [q['spec']['refId'] for q in mapa['data']['spec']['queries']])


def pinta(cfg, data):
    code = ('const CFG = ' + json.dumps(cfg) + ';\n' + atalaya.ui('base.js') + atalaya.ui('panorama.js')
            + '\nprocess.stdout.write(render(JSON.parse(require("fs").readFileSync(0)), h));')
    done = subprocess.run(['node', '-e', code], input=json.dumps(data), text=True,
                          encoding='utf-8', capture_output=True)
    if done.returncode:
        raise AssertionError(done.stderr)
    return done.stdout


class Panorama(unittest.TestCase):
    def test_las_cifras_avisan_solo_cuando_toca(self):
        cfg = {'tipo': 'cifras', 'cards': [{'ref': 'a', 'label': 'Sin señal', 'alert': 'bad'},
                                           {'ref': 'b', 'label': 'En línea'},
                                           {'ref': 'c', 'label': 'API', 'estado': ['Responde', 'Sin respuesta']}]}
        out = pinta(cfg, {'a': [serie(2)], 'b': [serie(9)], 'c': [serie(0)]})
        self.assertEqual(out.count('card kpi bad'), 2)
        self.assertIn('Sin respuesta', out)
        self.assertNotIn('card kpi bad', pinta(cfg, {'a': [serie(0)], 'b': [serie(9)], 'c': [serie(1)]}))

    def test_una_cifra_sin_dato_no_presume_de_cero(self):
        out = pinta({'tipo': 'cifras', 'cards': [{'ref': 'a', 'label': 'Críticos', 'alert': 'bad'}]}, {})
        self.assertIn('—', out)

    def test_las_barras_van_de_mayor_a_menor_y_se_cortan(self):
        cfg = {'tipo': 'barras', 'titulo': 'Disco', 'ref': 'a', 'nombre': ['maquina'], 'top': 2, 'unit': '%',
               'warn': 75, 'bad': 90}
        out = pinta(cfg, {'a': [serie(10, maquina='baja'), serie(95, maquina='alta'), serie(80, maquina='media')]})
        self.assertLess(out.index('alta'), out.index('media'))
        self.assertNotIn('baja', out)
        self.assertIn('class="bad"', out)
        self.assertIn('class="warn"', out)

    def test_la_curva_pinta_una_linea_por_serie_con_su_nombre(self):
        cfg = {'tipo': 'curva', 'titulo': 'Uso', 'series': [['a', 'CPU'], ['b', 'RAM']], 'unit': '%'}
        out = pinta(cfg, {'a': [serie(values=[1, 2, 3], ts=[0, 1, 2])], 'b': [serie(values=[4, 5, 6], ts=[0, 1, 2])]})
        self.assertEqual(out.count('<polyline'), 2)
        self.assertIn('RAM', out)
        largo = pinta(cfg, {'a': [serie(values=[1, 2], ts=[0, 7 * 86400000])]})
        self.assertRegex(largo, r'<div class="eje"><span>\d{1,2}/\d{1,2}')

    def test_la_lista_escapa_y_solo_enlaza_a_https(self):
        cfg = {'tipo': 'lista', 'titulo': 'Te esperan', 'refs': ['a'], 'nombre': ['repo'], 'detalle': ['que'],
               'url': 'url', 'vacio': 'Nada pendiente'}
        out = pinta(cfg, {'a': [serie(repo='<b>x', que='PR', url='javascript:alert(1)')]})
        self.assertIn('&lt;b&gt;x', out)
        self.assertNotIn('javascript:', out)
        self.assertIn('href="https://x.test/1"',
                      pinta(cfg, {'a': [serie(repo='y', que='PR', url='https://x.test/1')]}))
        self.assertIn('Nada pendiente', pinta(cfg, {}))


def de_fabrica(uid):
    doc = viejo()
    doc['metadata']['name'] = uid
    doc['spec']['elements']['panel-1'] = {'kind': 'Panel', 'spec': {'title': 'LXC activos', 'data': {'spec': {
        'queries': [{'kind': 'PanelQuery', 'spec': {'refId': 'A', 'hidden': False, 'query': {
            'kind': 'DataQuery', 'group': 'prometheus', 'version': 'v0', 'datasource': {'name': 'infra-prom'},
            'spec': {'expr': 'sum(x{equipo=~"$equipo"})', 'format': 'table', 'instant': True}}}}]}}}}
    return doc


class Paginas(unittest.TestCase):
    def test_las_curvas_piden_un_periodo_y_no_un_instante(self):
        for uid, blocks in atalaya.PAGINAS.items():
            for name, *_, block in blocks:
                if block['tipo'] == 'curva' and not block.get('rango'):
                    for source, _ in block['series']:
                        if source[0] != 'de':
                            self.assertTrue(source[-1]['range'], uid + ' ' + name)

    def test_panorama_va_delante_y_no_toca_las_pestanas(self):
        doc = atalaya.panorama(de_fabrica('infra-pve'), 'infra-pve')
        tabs = doc['spec']['layout']['spec']['tabs']
        self.assertEqual([t['spec']['title'] for t in tabs], ['Panorama', 'Ahora', 'Detalle'])
        cajas = [i['spec'] for i in tabs[0]['spec']['layout']['spec']['items']]
        celdas = [(x, y) for c in cajas for x in range(c['x'], c['x'] + c['width'])
                  for y in range(c['y'], c['y'] + c['height'])]
        self.assertEqual(len(celdas), len(set(celdas)))
        self.assertLessEqual(max(c['x'] + c['width'] for c in cajas), 24)

    def test_reutiliza_la_consulta_del_panel_con_sus_filtros(self):
        doc = atalaya.panorama(de_fabrica('infra-pve'), 'infra-pve')
        cifras = doc['spec']['elements']['atalaya-cifras']['spec']['data']['spec']['queries']
        propia = [q['spec']['query']['spec'] for q in cifras
                  if q['spec']['query']['spec']['expr'] == 'sum(x{equipo=~"$equipo"})']
        self.assertEqual(len(propia), 1)
        self.assertNotIn('format', propia[0])

    def test_cada_pagina_marca_su_apartado(self):
        doc = atalaya.panorama(de_fabrica('infra-pve'), 'infra-pve')
        code = doc['spec']['elements']['atalaya-cabecera']['spec']['vizConfig']['spec']['options']['afterRender']
        self.assertIn("const PAGE = 'infra-pve'", code)
        out = render_cabecera(code)
        self.assertIn('href="/d/infra-pve" class="on"', out)

    def test_todas_las_paginas_estan_definidas(self):
        self.assertEqual(set(atalaya.PAGINAS), {'infra-servicios', 'infra-pve', 'infra-npm', 'infra-seguridad',
                                                'infra-cloudflare', 'infra-agentes'})


class Movil(unittest.TestCase):
    DATOS = {
        'todo': [serie(2, que='El equipo no informa', donde='prueba')], 'ficha': HOSTS,
        'h_web': [serie(1, web='reservas.example'), serie(0, web='fuera.example')],
        'h_host': [serie(1), serie(0)], 'h_doc': [serie(estado='running', salud='-')], 'h_gw': [serie(1, nombre='WAN')],
        'up': [serie(99.5)], 'cve': [serie(12)], 'altos': [serie(300)], 'ip': [serie(ip='198.51.100.7')],
        'pcpu': [serie(7, nombre='Reservas')], 'pmem': [serie(41, nombre='Reservas')],
        'up24': [serie(99.9, web='reservas.example')], 'lat': [serie(0.12, web='reservas.example')],
        'cpur': [serie(9, values=[8, 9])], 'memr': [serie(55, values=[54, 55])], 'net': [serie(125000)],
        'cf': [serie(321)], 'esperan': [serie(2)]}

    def doc(self):
        return atalaya.movil('vector(1)')

    def dibujo(self, data):
        code = self.doc()['spec']['elements']['atalaya-movil']['spec']['vizConfig']['spec']['options']['afterRender']
        code = code.split('\nconst failed')[0] + '\nprocess.stdout.write(render(JSON.parse(require("fs").readFileSync(0)), h));'
        done = subprocess.run(['node', '-e', code], input=json.dumps(data), text=True, encoding='utf-8', capture_output=True)
        if done.returncode:
            raise AssertionError(done.stderr)
        return done.stdout

    def test_es_un_panel_propio_de_una_sola_columna(self):
        doc = self.doc()
        self.assertEqual(doc['metadata']['name'], 'infra-movil')
        cells = doc['spec']['layout']['spec']['items']
        self.assertEqual([(c['spec']['x'], c['spec']['width']) for c in cells], [(0, 24)])
        refs = {q['spec']['refId'] for q in
                doc['spec']['elements']['atalaya-movil']['spec']['data']['spec']['queries']}
        self.assertLessEqual(set(self.DATOS), refs)

    def test_ensena_estado_equipos_webs_y_lo_que_hay_que_atender(self):
        out = self.dibujo(self.DATOS)
        for text in ('1 incidencia activa', 'El equipo no informa', 'Reservas', 'Sin señal', 'RAM 41 %',
                     'reservas.example', '99,90 %', '198.51.100.7', '321', 'Ver versión de escritorio'):
            self.assertIn(text, out)
        self.assertIn('href="/d/infra-servicios?var-equipo=ct-113"', out)
        self.assertIn('href="/d/infra-inicio?escritorio=1"', out)

    def test_sin_datos_no_presume_de_salud(self):
        out = self.dibujo({})
        self.assertIn('Sin datos', out)
        self.assertNotIn('Todo operativo', out)

    def salto(self, ancho, search='', guardado=None, page='infra-inicio'):
        code = (atalaya.ui('base.js') + "const PAGE = '%s';\n" % page + atalaya.ui('cabecera.js') + """
const store = new Map(%s), went = [];
saltoMovil({innerWidth: %d, location: {search: '%s', replace: u => went.push(u)},
  sessionStorage: {getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v)}});
process.stdout.write(went.join());""" % (json.dumps([['atalaya-escritorio', '1']] if guardado else []), ancho, search))
        return subprocess.run(['node', '-e', code], capture_output=True, text=True, encoding='utf-8', check=True).stdout

    def test_desde_un_movil_el_resumen_salta_a_la_vista_movil(self):
        self.assertEqual(self.salto(390), '/d/infra-movil?kiosk')

    def test_no_salta_en_escritorio_ni_si_se_ha_pedido_quedarse(self):
        self.assertEqual(self.salto(1400), '')
        self.assertEqual(self.salto(390, '?escritorio=1'), '')
        self.assertEqual(self.salto(390, guardado=True), '')
        self.assertEqual(self.salto(390, '?dtab=Detalle'), '')
        self.assertEqual(self.salto(390, page='infra-pve'), '')


def render_cabecera(after):
    code = after.split('\nconst failed')[0] + '\nprocess.stdout.write(render({}, h));'
    return subprocess.run(['node', '-e', code], capture_output=True, text=True, encoding='utf-8', check=True).stdout


if __name__ == '__main__':
    unittest.main()
