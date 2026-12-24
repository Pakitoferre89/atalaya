import importlib.util
import io
import json
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('atalaya_ui', ROOT / 'grafana-atalaya.py')
atalaya = importlib.util.module_from_spec(spec)
spec.loader.exec_module(atalaya)


def setUpModule():
    if not shutil.which('node'):
        raise unittest.SkipTest('Dibuja con Node.js, y aquí no está.')


def serie(value=1, values=None, ts=None, lines=None, **labels):
    return {'l': labels, 'v': value, 'vs': values or [value], 'ts': ts or [0], 'lines': lines or []}


def render(name, data):
    """Ejecuta en node el dibujo de un panel, igual que lo hace el navegador."""
    code = (atalaya.ui('base.js') + (atalaya.ui('pulso.js') if name == 'cabecera' else '') + atalaya.ui(name + '.js')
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


class AlDia(unittest.TestCase):
    """El último punto de una gráfica de 30 días puede tener seis horas: la cifra no sale de ahí."""

    def frescas(self, series):
        code = atalaya.ui('base.js') + '\nprocess.stdout.write(JSON.stringify(h.read(h.frescas(JSON.parse(require("fs").readFileSync(0))))));'
        done = subprocess.run(['node', '-e', code], input=json.dumps(series), text=True, encoding='utf-8', capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    @staticmethod
    def frame(ref, times, values, **labels):
        return {'refId': ref, 'fields': [{'name': 'Time', 'type': 'time', 'values': times},
                                         {'name': 'Value', 'type': 'number', 'labels': labels, 'values': values}]}

    def test_la_cifra_es_la_de_ahora(self):
        out = self.frescas([self.frame('a', [0, 6], [70, 77]), self.frame('a_ya', [9], [76])])
        self.assertEqual(list(out), ['a'])
        self.assertEqual((out['a'][0]['v'], out['a'][0]['vs'], out['a'][0]['ts']), (76, [70, 77, 76], [0, 6, 9]))

    def test_cada_serie_con_la_suya(self):
        out = self.frescas([self.frame('a', [0], [1], equipo='x'), self.frame('a', [0], [2], equipo='y'),
                            self.frame('a_ya', [9], [5], equipo='y')])
        self.assertEqual([s['v'] for s in out['a']], [1, 5])

    def test_en_tabla_tambien(self):
        tabla = {'refId': 'a_ya', 'fields': [{'name': 'Time', 'type': 'time', 'values': [9, 9]},
                                             {'name': 'equipo', 'type': 'string', 'values': ['y', 'x']},
                                             {'name': 'Value', 'type': 'number', 'values': [5, 4]}]}
        out = self.frescas([self.frame('a', [0], [1], equipo='x'), self.frame('a', [0], [2], equipo='y'), tabla])
        self.assertEqual([s['v'] for s in out['a']], [4, 5])

    def test_no_se_repite_un_punto_ni_se_va_hacia_atras(self):
        self.assertEqual(self.frescas([self.frame('a', [0, 9], [1, 2]), self.frame('a_ya', [9], [2])])['a'][0]['vs'], [1, 2])

    def test_cada_grafica_lleva_su_valor_de_ahora(self):
        def pregunta(ref, kind='prometheus', **mas):
            return atalaya.query((ref, 'up', kind, mas), '')
        hecho = atalaya.envuelve(1, [pregunta('a'), pregunta('b', instant=True, range=False), pregunta('c', 'loki', queryType='range')], {}, '')
        refs = {q['spec']['refId']: q['spec']['query']['spec'] for q in hecho['spec']['data']['spec']['queries']}
        self.assertEqual(sorted(refs), ['a', 'a_ya', 'b', 'c'])
        self.assertEqual((refs['a_ya']['instant'], refs['a_ya']['range'], refs['a_ya']['expr']), (True, False, 'up'))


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


class Pulso(unittest.TestCase):
    """El indicador dice de cuándo son los datos, no cuándo se ha pintado la página."""
    OP = dict(ct=112, nombre='archivos', que='Parches', estado='Sincronizando', desde=900, pct=80, pasos=[
        dict(t='Copia y snapshot', e='ok'), dict(t='12 vulnerabilidades eliminadas', e='ok'), dict(t='Paneles al día', e='ya')])

    def mira(self, ahora=1018, hoja=False, **estado):
        linea = json.dumps(dict(dict(tipo='estado', estado='sincronizado', texto='', hora=1000, operaciones=[], espera=[],
                                     analisis=500, cambio=400, sincronizado=600), **estado))
        code = (atalaya.ui('base.js') + atalaya.ui('pulso.js') + 'const D = {[PULSO]: [{lines: [%s]}]}, p = pulso(D, %d);'
                % (json.dumps(linea), ahora) + 'process.stdout.write(%s);'
                % (f'hojaPulso(p, {ahora}, "12:30")' if hoja else 'p.tone + "|" + p.nombre + "|" + p.texto'))
        done = subprocess.run(['node', '-e', code], text=True, encoding='utf-8', capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_los_seis_estados(self):
        for estado, texto, sale in (('sincronizado', '', 'good|Sincronizado|Comprobado hace 18 s'),
                                    ('actualizando', 'Instalando 4 paquetes', 'info|Actualizando|Instalando 4 paquetes'),
                                    ('analizando', 'Verificando vulnerabilidades', 'viola|Analizando|Verificando vulnerabilidades'),
                                    ('pendiente', '2 comprobaciones pendientes', 'warn|Pendiente|2 comprobaciones pendientes'),
                                    ('antiguo', 'Sin análisis reciente: x', 'viejo|Datos antiguos|Sin análisis reciente: x'),
                                    ('error', 'No se ha podido actualizar x', 'bad|Error|No se ha podido actualizar x')):
            self.assertEqual(self.mira(estado=estado, texto=texto), sale)

    def test_si_deja_de_informar_no_parece_al_dia(self):
        self.assertEqual(self.mira(ahora=1000 + 35 * 60), 'viejo|Datos antiguos|Última noticia hace 35 min')

    def test_la_hoja_ensena_pasos_porcentaje_y_las_cuatro_fechas(self):
        out = self.mira(hoja=True, estado='analizando', operaciones=[self.OP])
        for texto in ('ATALAYA · ACTIVIDAD EN CURSO', 'CT 112 · archivos', '12 vulnerabilidades eliminadas', '80 %', 'Último análisis',
                      'Último cambio aplicado', 'Última sincronización', 'Vista refrescada', '12:30'):
            self.assertIn(texto, out)

    def test_en_el_pc_la_lista_de_espera_sigue_siendo_de_ocho(self):
        out = self.mira(hoja=True, espera=[dict(que=f'tarea {n}', estado='Programada', cuando=1) for n in range(12)])
        self.assertEqual(out.count('tarea '), 8)

    def test_nada_de_lo_que_llega_se_ejecuta(self):
        out = self.mira(hoja=True, estado='<b>', operaciones=[dict(self.OP, nombre='<img onerror=x>', pct='<i>')])
        self.assertNotIn('<img', out)
        self.assertNotIn('<i>"', out)

    def test_la_hoja_no_hereda_el_recorte_del_panel(self):
        """24/12: en el 08 llevaba la clase de Grafana con «contain: size» y quedaba en 16 px, tapada por el panel de debajo."""
        code = atalaya.ui('base.js') + atalaya.ui('pulso.js') + '''
          const nodo = (mas = {}) => ({style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, querySelector: () => nodo(), contains: () => false, remove() {}, ...mas});
          let caja = null;
          const boton = nodo({isConnected: true, getBoundingClientRect: () => ({bottom: 40, left: 10})});
          const body = {append: n => { caja = n; }};
          const element = {querySelector: () => boton, classList: ['css-1-panel-content'], parentElement: body};
          const win = {innerWidth: 1600, setInterval: () => 1, clearInterval() {}, document: {body, addEventListener() {}, createElement: () => nodo(), getElementById: () => caja}};
          pulsar({element}, {}, win);
          boton.onclick();
          process.stdout.write(JSON.stringify([caja.className, caja.style]));'''
        done = subprocess.run(['node', '-e', code], text=True, encoding='utf-8', capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        clases, estilo = json.loads(done.stdout)
        self.assertEqual(clases, 'css-1-panel-content')
        self.assertEqual({k: estilo.get(k) for k in ('contain', 'overflow', 'padding')}, dict(contain='none', overflow='visible', padding='0'))

    def test_todas_las_cabeceras_lo_llevan(self):
        head = atalaya.panel(930, 'cabecera', 'vector(0)')['spec']
        self.assertIn('infra_atalaya', json.dumps(head['data']))
        self.assertIn('pulsar(context', head['vizConfig']['spec']['options']['afterRender'])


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

    def test_si_cloudflare_no_contesta_se_pregunta_a_otro(self):
        space, asked = {}, []
        exec(atalaya.colector(self.COLECTOR), space)

        def fake(url, timeout):
            asked.append(url)
            if 'cloudflare' in url:
                raise OSError
            return io.BytesIO(b'8.8.4.4')

        with mock.patch.object(space['urllib'].request, 'urlopen', fake):
            self.assertEqual(space['ip_publica'](), ['infra_ip_publica{ip="8.8.4.4"} 1'])
        self.assertEqual(len(asked), 2)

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


class SinOpnsense(unittest.TestCase):
    """Router, Internet y DNS para quien no tiene un cortafuegos que lo cuente."""
    PVE = ['infra_pve_status{recurso="node/pve",nombre="node/pve"} 1', 'infra_pve_status{recurso="lxc/101",nombre="web"} 1']
    ROUTER, FUERA = '192.0.2.1', ('1.1.1.1', '8.8.8.8', '9.9.9.9')

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.space = {'root': Path(temp.name), 'config': Path(temp.name)}
        exec(atalaya.colector(Instalacion.COLECTOR), self.space)
        self.vivos, self.dns, self.preguntas, self.now = {self.ROUTER, *self.FUERA}, True, [], 10000
        self.space['proxmox'] = self.proxmox
        self.space['socket'] = mock.Mock(create_connection=self.conecta, getaddrinfo=self.resuelve)
        patcher = mock.patch.object(self.space['time'], 'time', lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)

    def proxmox(self, path):
        self.preguntas.append(path)
        if 'rrddata' in path:
            return [{'time': 1, 'netin': 500.5, 'netout': 70}, {'time': 2}]
        return [{'iface': 'nic0', 'active': 1}, {'iface': 'vmbr0', 'active': 1, 'gateway': self.ROUTER}]

    def conecta(self, address, timeout):
        if address[0] not in self.vivos:
            raise TimeoutError
        if address[0] == self.ROUTER:
            raise ConnectionRefusedError                # rechazar también es contestar
        return mock.Mock()

    def resuelve(self, *args):
        if not self.dns:
            raise OSError

    def pregunta(self, lines=None):
        found = {}
        for line in self.space['salidas'](self.PVE if lines is None else lines):
            name = re.search(r'(?:nombre|sentido)="([^"]+)"', line)[1]
            found[name] = float(line.split()[-1])
        return found

    def test_todo_bien(self):
        self.assertEqual(self.pregunta(), {'in': 500.5, 'out': 70, 'Router': 1, 'Internet': 1, 'DNS': 1})
        self.assertIn('infra_gateway{nombre="Router",ip="192.0.2.1"} 1', self.space['salidas'](self.PVE))

    def test_el_router_se_pregunta_una_vez_por_hora(self):
        self.pregunta()
        self.pregunta()
        self.assertEqual(sum('network' in p for p in self.preguntas), 1)
        self.now += 3601
        self.pregunta()
        self.assertEqual(sum('network' in p for p in self.preguntas), 2)

    def test_cada_cosa_falla_por_separado(self):
        self.pregunta()
        self.dns = False
        self.assertEqual([self.pregunta()[k] for k in ('Router', 'Internet', 'DNS')], [1, 1, 0])
        self.vivos = {self.ROUTER}
        self.assertEqual([self.pregunta()[k] for k in ('Router', 'Internet', 'DNS')], [1, 0, 0])
        self.vivos = set()
        self.assertEqual([self.pregunta()[k] for k in ('Router', 'Internet', 'DNS')], [0, 0, 0])

    def test_un_router_que_nunca_contesta_no_se_da_por_caido(self):
        self.vivos = set(self.FUERA)
        self.assertEqual(self.pregunta()['Router'], 1)   # si hay Internet, el router funciona
        self.vivos = set()
        self.assertNotIn('Router', self.pregunta())

    def test_con_opnsense_no_se_prueba_nada(self):
        (self.space['config'] / 'opnsense.json').write_text('{}')
        firewall = self.PVE + ['infra_pve_status{recurso="qemu/200",nombre="OPNsense"} 1']
        self.assertEqual(self.pregunta(firewall), {})
        self.assertEqual(self.preguntas, [])

    def test_con_el_cortafuegos_en_proxmox_el_trafico_es_el_suyo(self):
        self.assertNotIn('in', self.pregunta(self.PVE + ['infra_pve_status{recurso="qemu/200",nombre="pfSense"} 0']))

    def test_sin_proxmox_quedan_internet_y_dns(self):
        self.assertEqual(self.pregunta([]), {'Internet': 1, 'DNS': 1})

    def test_si_proxmox_falla_lo_demas_sigue(self):
        self.space['proxmox'] = mock.Mock(side_effect=OSError)
        with mock.patch('sys.stdout', io.StringIO()):
            self.assertEqual(self.pregunta(), {'Internet': 1, 'DNS': 1})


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

    def test_la_curva_marca_los_cambios_aplicados_en_su_hora(self):
        cfg = {'tipo': 'curva', 'titulo': 'Uso', 'series': [['a', 'CPU']], 'marcas': True}
        cambio = lambda hora, **mas: json.dumps(dict(dict(tipo='cambio', equipo='tienda', que='Parches', resultado='hecho', hora=hora), **mas))
        datos = {'a': [serie(values=[1, 2], ts=[0, 100000])], atalaya.MARCAS[0]: [serie(lines=[
            cambio(50), cambio(80, equipo='<b>x', resultado='deshecho'), cambio(900), 'rota'])]}
        out = pinta(cfg, datos)
        self.assertEqual(out.count('class="hito'), 2)               # el que queda fuera del periodo no se pinta
        self.assertIn('left:50.00%', out)
        self.assertRegex(out, r'class="hito viejo"[^>]*left:80\.00%[^>]*&lt;b&gt;x')
        self.assertIn('Cambios aplicados', out)
        self.assertNotIn('Cambios aplicados', pinta(cfg, {'a': datos['a']}))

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
    def test_la_carga_y_los_fallos_llevan_las_marcas_de_los_cambios(self):
        for uid, name in (('infra-pve', 'uso'), ('infra-seguridad', 'evolucion')):
            block = next(b for n, *_, b in atalaya.PAGINAS[uid] if n == name)
            page = atalaya.pagina(de_fabrica(uid)['spec'], block, 'vector(0)', 9)
            self.assertIn('tipo=\\"cambio\\"', json.dumps(page), uid)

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
                                                'infra-cloudflare'})


def grafana_panel(group, title, queries, transforms=(), defaults=None, overrides=(), **options):
    return {'kind': 'Panel', 'spec': {'id': 1, 'title': title, 'data': {'kind': 'QueryGroup', 'spec': {
        'queries': [{'kind': 'PanelQuery', 'spec': {'refId': ref, 'hidden': False, 'query': {
            'kind': 'DataQuery', 'group': 'prometheus', 'version': 'v0', 'datasource': {'name': 'infra-prom'},
            'spec': {'expr': expr, 'instant': True, 'range': False, 'format': 'table'}}}} for ref, expr in queries],
        'transformations': [{'kind': 'Transformation', 'group': name, 'spec': {'options': o}} for name, o in transforms],
        'queryOptions': {}}},
        'vizConfig': {'kind': 'VizConfig', 'group': group, 'version': '1', 'spec': {
            'options': options, 'fieldConfig': {'defaults': defaults or {}, 'overrides': [
                {'matcher': {'id': 'byName', 'options': name}, 'properties': [
                    {'id': k, 'value': v} for k, v in props.items()]} for name, props in overrides]}}}}}


SEMAFORO = [{'type': 'value', 'options': {'0': {'text': 'Caído', 'color': '#dc3c3d'},
                                          '1': {'text': 'Activo', 'color': '#0aac23'}}}]
SONDAS = grafana_panel('table', 'Sondas  /  estado actual', [('A', 'probe_success')], [
    ('filterFieldsByName', {'include': {'names': ['web', 'ruta', 'Value']}}),
    ('organize', {'indexByName': {'web': 0, 'ruta': 1, 'Value': 2}, 'excludeByName': {},
                  'renameByName': {'web': 'Dominio', 'ruta': 'Trayecto', 'Value': 'Estado'}}),
    ('convertFieldType', {'conversions': [{'targetField': 'Estado', 'destinationType': 'string'}]})],
    {'mappings': SEMAFORO, 'noValue': '—'}, [('Estado', {'custom.cellOptions': {'type': 'pill'}})])
DISCO = grafana_panel('table', 'Disco raíz', [('A', 'infra_disk')], [
    ('seriesToRows', {}), ('organize', {'excludeByName': {'Time': True}, 'indexByName': {}, 'renameByName': {}}),
    ('sortBy', {'sort': [{'field': 'Value', 'desc': True}]})], {}, [('Value', {
        'custom.cellOptions': {'type': 'gauge'}, 'min': 0, 'max': 100, 'unit': 'percent', 'decimals': 1,
        'color': {'mode': 'thresholds'},
        'thresholds': {'steps': [{'value': None, 'color': '#0aac23'}, {'value': 80, 'color': '#dc3c3d'}]}})])
CIFRA = grafana_panel('stat', 'Webs operativas', [('A', 'count(probe_success)')], (), {
    'color': {'mode': 'thresholds'}, 'decimals': 0,
    'thresholds': {'steps': [{'value': None, 'color': '#dc3c3d'}, {'value': 1, 'color': '#0aac23'}]}})


def columna(name, kind, values, titulo=None, **labels):
    return {'name': name, 'type': kind, 'values': values, 'labels': labels, 'config': {'displayNameFromDS': titulo} if titulo else {}}


ATENDER = grafana_panel('table', 'Qué atender ahora', [('A', 'ALERTS')], [
    ('organize', {'renameByName': {'que': 'Qué pasa', 'Value': 'Urgencia'}, 'excludeByName': {'Time': True}, 'indexByName': {}})],
    {'noValue': 'Nada que atender'})


class Movil(unittest.TestCase):
    """La misma Atalaya del PC, en el teléfono."""

    DATOS = {
        'todo': [serie(2, que='El equipo no informa', donde='prueba')], 'ficha': HOSTS,
        'h_web': [serie(1, web='reservas.example'), serie(0, web='fuera.example')],
        'h_host': [serie(1), serie(0)], 'h_gw': [serie(1, nombre='WAN')],
        'h_doc': [serie(estado='running', salud='healthy', equipo='ct-108', contenedor='db')],
        'up': [serie(99.5)], 'cve': [serie(12)], 'ip': [serie(ip='198.51.100.7')], 'pve': MAPA['pve'], 'web': MAPA['web'],
        'pcpu': [serie(7, nombre='Reservas')], 'pmem': [serie(41, nombre='Reservas')],
        'hist': [serie(web='reservas.example', values=[1, 1], ts=[0, 60000]), serie(web='fuera.example', values=[1, 0], ts=[0, 60000])],
        'up24': [serie(99.9, web='reservas.example')], 'lat': [serie(0.12, web='reservas.example')],
        'cpur': [serie(9, values=[8, 9], ts=[0, 60000])], 'memr': [serie(55, values=[54, 55], ts=[0, 60000])],
        'net': [serie(125000)], 'cf': [serie(321)], 'esperan': [serie(2)]}

    def pc(self):
        """El 01 del PC, con tres paneles en «Detalle»."""
        doc = viejo()
        doc['spec']['elements'] = {'panel-1': CIFRA, 'panel-2': SONDAS, 'panel-3': DISCO, 'panel-4': ATENDER}
        grid = doc['spec']['layout']['spec']['tabs'][1]['spec']['layout']['spec']['items']
        for number, y in ((3, 4), (4, 8)):
            grid.append(json.loads(json.dumps(grid[0])))
            grid[-1]['spec'].update(y=y, element={'kind': 'ElementReference', 'name': 'panel-%d' % number})
        doc['spec'].update(variables=[], timeSettings={'from': 'now-24h', 'to': 'now', 'autoRefresh': '30s'})
        return atalaya.portada(doc, 'vector(1)')

    def doc(self):
        return atalaya.movil(self.pc(), 'vector(1)')

    def panel(self, vista='Ahora'):
        doc = self.doc()
        tab = next(t for t in doc['spec']['layout']['spec']['tabs'] if t['spec']['title'] == vista)
        (item,) = tab['spec']['layout']['spec']['items']
        return doc['spec']['elements'][item['spec']['element']['name']]['spec']

    def dibujo(self, data, vista='Ahora', series=()):
        code = self.panel(vista)['vizConfig']['spec']['options']['afterRender'].replace(atalaya.BOOT_MOVIL, '')
        code += '\nconst x = JSON.parse(require("fs").readFileSync(0)); process.stdout.write(armazon(x.D, render(x.D, h, x.series)));'
        with tempfile.TemporaryDirectory() as folder:         # en Windows no cabe en la línea de órdenes
            script = Path(folder) / 'panel.js'
            script.write_text(code, encoding='utf-8')
            done = subprocess.run(['node', str(script)], input=json.dumps({'D': data, 'series': list(series)}),
                                  text=True, encoding='utf-8', capture_output=True)
        if done.returncode:
            raise AssertionError(done.stderr[-1500:])
        return done.stdout

    def consultas(self, vista):
        return [(q['spec']['refId'], q['spec']['query']['spec']['expr']) for q in self.panel(vista)['data']['spec']['queries']]

    def test_lo_que_sigue_abierto_no_se_llama_decision_tuya(self):
        """Cuenta propuestas abiertas y código sin desplegar, como «Sin terminar» en el PC: casi todo entra solo."""
        vista = self.dibujo(self.DATOS)
        self.assertIn('2 cosas sin terminar', vista)
        self.assertNotIn('tu decisión', vista)

    # --- cómo está hecho
    def test_tiene_las_mismas_subpestanas_que_el_pc_y_un_panel_en_cada_una(self):
        doc = self.doc()
        self.assertEqual(doc['metadata']['name'], 'infra-movil')
        tabs = doc['spec']['layout']['spec']['tabs']
        self.assertEqual([t['spec']['title'] for t in tabs], ['Ahora', 'Detalle'])
        for tab in tabs:
            grid = tab['spec']['layout']
            self.assertEqual((grid['kind'], grid['spec']['maxColumnCount'], grid['spec']['fillScreen'],
                              len(grid['spec']['items'])), ('AutoGridLayout', 1, True, 1))

    def test_nunca_consulta_mas_que_el_pc(self):
        pc = self.pc()
        for tab in pc['spec']['layout']['spec']['tabs']:
            cells = tab['spec']['layout']['spec']['items']
            total = sum(len(pc['spec']['elements'][c['spec']['element']['name']]['spec']['data']['spec']['queries']) for c in cells)
            shell = 3 if tab['spec']['title'] == 'Detalle' else 0       # la cabecera, que en el PC está en «Ahora»
            self.assertLessEqual(len(self.consultas(tab['spec']['title'])), total + shell, tab['spec']['title'])

    def test_no_repite_ninguna_consulta(self):
        for vista in ('Ahora', 'Detalle'):
            found = [json.dumps(q['spec']['query'], sort_keys=True) for q in self.panel(vista)['data']['spec']['queries']
                     if not q['spec']['refId'].endswith(atalaya.YA)]        # las del valor de ahora van con su gráfica
            self.assertEqual(len(found), len(set(found)), vista)

    def test_un_panel_que_no_sabe_dibujar_es_un_error_y_no_un_hueco(self):
        pc = self.pc()
        pc['spec']['elements']['panel-2'] = grafana_panel('panel-nuevo', 'Raro', [('A', 'x')])
        with self.assertRaisesRegex(ValueError, 'Raro'):
            atalaya.movil(pc)

    # --- cabecera y navegación
    def test_las_siete_secciones_estan_siempre_y_llevan_a_su_vista_de_movil(self):
        for vista in ('Ahora', 'Detalle'):
            out = self.dibujo(self.DATOS, vista)
            nav = out[out.index('<nav class="barra"'):out.index('</nav>')]
            self.assertEqual(re.findall(r'<b>([^<]+)</b>', nav), ['Resumen', 'Equipos', 'Proxmox', 'Seguridad', 'Más'])
            self.assertEqual(nav.count('<svg'), 5)
            self.assertEqual(re.findall(r'class="on"[^>]*aria-current="page"[^>]*>.*?<b>([^<]+)', nav), ['Resumen'])
            mas = out[out.index('id="hoja-mas"'):]
            self.assertEqual(re.findall(r'<b>([^<]+)</b>', mas)[:4], ['Tráfico', 'Cloudflare', 'Agentes IA', 'Versión de escritorio'])
            self.assertIn(f'class="on" aria-current="true" data-vista="{vista}"', out)

    def test_en_la_app_se_llega_al_servidor_vinculado_y_en_el_navegador_no(self):
        vacio = {'state': 'Done', 'series': []}
        self.assertNotIn('atalaya:servidor', self.pintado(vacio))
        app = 'Object.defineProperty(globalThis, "navigator", {value: {userAgent: "Mozilla/5.0 AtalayaApp"}});\n'
        self.assertIn('href="atalaya:servidor"', self.pintado(vacio, app))

    def test_la_ip_publica_se_ve_sin_desplegar_nada(self):
        out = self.dibujo(self.DATOS)
        linea = out[out.index('data-k="red"'):]
        self.assertIn('198.51.100.7', linea[:linea.index('</summary>')])

    def test_ningun_enlace_lleva_al_pc_salvo_el_que_lo_dice(self):
        for vista in ('Ahora', 'Detalle'):
            out = self.dibujo(self.DATOS, vista)
            hrefs = set(re.findall(r'href="(/d/[^"]+)"', out))
            pc = {u for u in hrefs if not u.startswith('/d/infra-movil')}
            self.assertEqual(pc, {'/d/infra-inicio?escritorio=1&amp;dtab=' + vista})
            self.assertTrue(all('kiosk' in u for u in hrefs - pc), hrefs)

    def test_la_cabecera_dice_como_va_todo(self):
        out = self.dibujo(self.DATOS)
        self.assertRegex(out, r'class="veredicto bad"[^>]*aria-label="1 incidencia activa"><i></i><span>1 aviso</span>')
        self.assertIn('Todo operativo', self.dibujo(dict(self.DATOS, todo=[])))

    def test_sin_datos_no_presume_de_salud(self):
        for vista in ('Ahora', 'Detalle'):
            out = self.dibujo({}, vista)
            self.assertIn('Sin datos', out)
            self.assertNotIn('Todo operativo', out)
            self.assertNotIn('Nada que atender', out)
            self.assertNotIn('NaN', out)

    def test_solo_dice_que_no_hay_nada_que_atender_si_el_colector_contesta(self):
        self.assertIn('Nada que atender', self.dibujo(dict(self.DATOS, todo=[]), 'Detalle'))
        self.assertNotIn('Nada que atender', self.dibujo({}, 'Detalle'))

    def test_mientras_carga_no_dice_que_falten_datos(self):
        out = self.pintado({'state': 'Loading', 'series': []})
        self.assertIn('Cargando…', out)
        self.assertNotIn('Sin datos', out)

    def test_si_falla_la_consulta_la_navegacion_sigue_ahi(self):
        out = self.pintado({'state': 'Error', 'series': []})
        self.assertIn('No se pudo consultar', out)
        self.assertIn('<nav class="barra"', out)

    def pintado(self, panel_data, antes=''):
        """Lo que llega a la página pasando por el arranque de verdad."""
        code = self.panel()['vizConfig']['spec']['options']['afterRender'].replace('return montar(context, ', 'process.stdout.write(')
        script = antes + 'const context = {panelData: %s, grafana: {}};\n%s' % (json.dumps(panel_data), code)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'panel.js'
            path.write_text(script, encoding='utf-8')
            return subprocess.run(['node', str(path)], capture_output=True, text=True, encoding='utf-8', check=True).stdout

    # --- Resumen › Ahora
    def test_ensena_estado_equipos_webs_y_lo_que_hay_que_atender(self):
        out = self.dibujo(self.DATOS)
        for text in ('El equipo no informa', 'reservas.example', '99,90 %', '198.51.100.7', '321', 'Versión de escritorio', 'OPNsense'):
            self.assertIn(text, out)
        anillo = lambda html: re.search(r'data-salud="(\d+)"', html)[1]
        self.assertEqual(anillo(out), anillo(render('kpi', self.DATOS)))       # el mismo que en el PC

    def test_una_web_caida_se_ve_sin_desplegar_la_lista(self):
        out = self.dibujo(self.DATOS)
        lista = out[out.index('data-lista="Servicios web"'):]
        self.assertTrue(lista.startswith('data-lista="Servicios web" data-primeras="1"'), lista[:80])
        self.assertLess(lista.index('fuera.example'), lista.index('reservas.example'))

    # --- armazón
    def test_la_hora_es_la_de_los_ultimos_datos_buenos(self):
        bien = {'state': 'Done', 'series': [{'refId': 'ficha', 'fields': [columna('Time', 'time', [1]), columna('Value', 'number', [1], equipo='ct-1')]}]}
        reloj = 'const window = {location: {search: ""}, atalayaMovil: {horas: {"infra-inicioAhora": "88:88"}}};\n'
        hora = lambda data: re.search(r'<dt>Vista refrescada</dt><dd>([^<]*)</dd>', self.pintado(data, reloj))[1]
        bien['series'].append({'refId': 'pulso-do-not-chunk', 'fields': [
            columna('Time', 'time', [1]), columna('Line', 'string', ['{"tipo": "estado", "estado": "sincronizado", "hora": 1}'])]})
        self.assertRegex(hora(bien), r'^\d\d:\d\d$')
        self.assertNotEqual(hora(bien), '88:88')
        for estado in ('Loading', 'Error'):
            self.assertEqual(hora(dict(bien, state=estado)), '88:88')

    def hoja_movil(self, **estado):
        linea = json.dumps(dict(dict(tipo='estado', estado='sincronizado', texto='', hora=time.time(), operaciones=[], espera=[],
                                     analisis=500, cambio=0, sincronizado=600), **estado))
        out = self.pintado({'state': 'Done', 'series': [{'refId': 'pulso-do-not-chunk', 'fields': [
            columna('Time', 'time', [1]), columna('Line', 'string', [linea])]}]})
        return out[out.index('id="hoja-pulso"'):out.index('id="hoja-elegir"')]

    def test_la_hoja_junta_lo_que_espera_por_hora_y_por_trabajo(self):
        siete = int(time.time()) + 60
        espera = [dict(que=f'{n}: quitar programas que sobran', estado='Programada', cuando=siete, tipo='sobra', equipo=n) for n in ('uno', 'dos', 'tres')]
        espera += [dict(que='MI_TIENDA · ACTUALIZACIÓN LISTA', estado='Programada', cuando=siete, tipo='desplegar', equipo='mi_tienda'),
                   dict(que='1 parche de seguridad', estado='Esperando aprobación', cuando=0, tipo='parches', equipo='uno'),
                   dict(que='algo de una versión anterior', estado='Esperando aprobación', cuando=0)]
        out = self.hoja_movil(espera=espera)
        self.assertEqual(out.count('class="turno'), 2)                      # las 07:00 y lo que espera el botón
        self.assertEqual(out.count('Quitar lo que sobra'), 1)
        for texto in ('uno, dos y tres', 'Mi tienda', 'Se aplican solas', 'Esperan tu botón', 'Parches de seguridad', 'algo de una versión anterior'):
            self.assertIn(texto, out)
        self.assertNotIn('ACTUALIZACIÓN LISTA', out)

    def test_la_hoja_ensena_lo_que_esta_en_marcha_y_no_ejecuta_nada(self):
        out = self.hoja_movil(estado='actualizando', texto='Instalando <img onerror=x>', operaciones=[Pulso.OP],
                              espera=[dict(que='x', estado='Programada', cuando=1, tipo='<img>', equipo='<img onerror=x>')])
        self.assertIn('CT 112 · archivos', out)
        self.assertIn('80 %', out)
        self.assertNotIn('<img', out)

    def test_el_indicador_se_ve_como_un_boton(self):
        out = self.pintado({'state': 'Done', 'series': [{'refId': 'pulso-do-not-chunk', 'fields': [
            columna('Time', 'time', [1]), columna('Line', 'string', ['{"tipo": "estado", "estado": "sincronizado", "hora": 1}'])]}]})
        boton = re.search(r'<button[^>]*data-hoja="pulso".*?</button>', out)[0]
        self.assertIn('<svg class="ic ch"', boton)
        css = atalaya.ui('movil.css')
        self.assertRegex(css, r'\.at\.movil \.sinc\{[^}]*border:1px solid')
        self.assertIn('.at.movil .sinc[aria-expanded=true] .ch{transform:rotate(180deg)}', css)

    def test_la_hoja_del_pulso_se_puede_cerrar(self):
        """24/12: ocupaba casi toda la pantalla y solo se cerraba tocando fuera."""
        out = self.pintado({'state': 'Done', 'series': [{'refId': 'pulso-do-not-chunk', 'fields': [
            columna('Time', 'time', [1]), columna('Line', 'string', ['{"tipo": "estado", "estado": "sincronizado", "hora": 1}'])]}]})
        hoja = out[out.index('id="hoja-pulso"'):out.index('id="hoja-elegir"')]
        self.assertRegex(hoja, r'class="tope">.*<button type="button" class="fuera" data-cerrar aria-label="Cerrar">')
        self.assertRegex(atalaya.ui('movil.css'), r'\.at\.movil \.act \.tope\{[^}]*position:sticky')         # a la vista aunque se baje

    def test_una_hoja_se_cierra_arrastrandola_hacia_abajo(self):
        code = "const PAGE = '', VISTA = '', VISTAS = [], PERIODO = '', FIJO = '', FILTROS = [];\n" + ''.join(map(atalaya.ui, ('base.js', 'tactil.js', 'armazon.js'))) + """
const gesto = (puntos, {baja = 0, tope = false, fin = 'touchend', dedos = 1, cada = 100} = {}) => {
  const hoja = {scrollTop: baja, style: {}}, raiz = {}, vistos = [];
  let cerradas = 0, quietos = 0;
  const target = {closest: q => q === '.hoja.arriba' ? hoja : q === '.tope' && tope ? {} : null};
  const ev = ([x, y], i, type) => ({type, target, timeStamp: i * cada, cancelable: true, touches: Array(dedos).fill({clientX: x, clientY: y}), preventDefault: () => quietos++});
  arrastre(raiz, () => cerradas++);
  raiz.ontouchstart(ev(puntos[0], 0, 'touchstart'));
  puntos.slice(1).forEach((p, i) => { raiz.ontouchmove(ev(p, i + 1, 'touchmove')); vistos.push(hoja.style.transform || ''); });
  raiz[fin === 'touchend' ? 'ontouchend' : 'ontouchcancel'](ev(puntos.at(-1), puntos.length - 1, fin));
  return [cerradas, quietos, vistos.at(-1), hoja.style.transform || ''];
};
process.stdout.write(JSON.stringify({
  lejos: gesto([[0, 0], [0, 40], [0, 120]]), rapido: gesto([[0, 0], [0, 40]], {cada: 40}), poco: gesto([[0, 0], [0, 20], [0, 40]], {cada: 300}),
  arrepentido: gesto([[0, 0], [0, 120], [0, 10]], {cada: 300}), leyendo: gesto([[0, 0], [0, 120]], {baja: 50}), cabecera: gesto([[0, 0], [0, 120]], {baja: 50, tope: true}),
  sube: gesto([[0, 0], [0, -30], [0, 120]]), lado: gesto([[0, 0], [60, 20], [60, 120]]), cortado: gesto([[0, 0], [0, 120]], {fin: 'touchcancel'}), pellizco: gesto([[0, 0], [0, 120]], {dedos: 2})}));"""
        out = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(out.returncode, 0, out.stderr[-400:])
        out = json.loads(out.stdout)
        self.assertEqual(out['lejos'], [1, 2, 'translateY(120px)', ''])             # sigue al dedo y al soltar queda limpia
        self.assertEqual({k: v[0] for k, v in out.items()}, dict(lejos=1, rapido=1, poco=0, arrepentido=0, leyendo=0, cabecera=1, sube=0, lado=0, cortado=0, pellizco=0))
        for name in ('leyendo', 'sube', 'lado', 'pellizco'):
            self.assertEqual(out[name][1], 0, name)                                  # ahí manda el desplazamiento de siempre
        self.assertEqual({v[3] for v in out.values()}, {''})

    def test_la_vista_del_telefono_no_comparte_estilos_ni_dibujos_con_el_pc(self):
        estilos = lambda panel: panel['vizConfig']['spec']['options']['styles']
        for vista in ('Ahora', 'Detalle'):
            self.assertEqual(estilos(self.panel(vista)), atalaya.estilos(movil=True))
        self.assertNotIn(atalaya.ui('panorama.js'), self.panel('Detalle')['vizConfig']['spec']['options']['afterRender'])
        for name, element in self.pc()['spec']['elements'].items():
            options = element['spec']['vizConfig']['spec']['options']
            if name.startswith('atalaya-'):
                self.assertEqual(options['styles'], atalaya.estilos(), name)
            for pieza in ('tactil.js', 'armazon.js', 'movil.js', 'nativo.js'):
                self.assertNotIn(atalaya.ui(pieza)[:200], options.get('afterRender', ''), name)

    def test_ninguna_tarjeta_queda_debajo_del_menu(self):
        css = atalaya.ui('movil.css')
        self.assertRegex(css, r'\.rollo\{[^}]*padding-bottom:calc\(var\(--alto\) \+ var\(--pie\) \+ \d+px\)')
        self.assertRegex(css, r'\.barra\{[^}]*bottom:var\(--pie\);height:var\(--alto\)')
        self.assertIn('env(safe-area-inset-bottom)', css)
        # Desde la pantalla de inicio no hay barra de Safari: el menú se separa de la raya de abajo del iPhone.
        self.assertRegex(css, r'@media \(display-mode:standalone\)\{\.at\.movil\{--pie:max\(26px,env\(safe-area-inset-bottom\)\)')

    def test_el_cristal_la_letra_del_iphone_y_menos_movimiento(self):
        css = atalaya.ui('movil.css')
        self.assertRegex(css, r'-webkit-backdrop-filter:blur\(')
        self.assertIn('font-family:-apple-system,BlinkMacSystemFont', css)
        self.assertRegex(css, r'prefers-reduced-motion:reduce\)\{[^}]*animation:none!important;transition:none!important')
        self.assertNotRegex(css, r'@import|url\(')                       # ninguna letra ni imagen de fuera
        for campo in re.findall(r'\.at\.movil (?:input|label>select|\.campos select)\{([^}]*)\}', css):
            self.assertIn('font-size:16px', campo)                       # con menos, Safari amplía la página al tocar

    # --- Resumen › Detalle, desde los paneles del PC
    def test_una_tabla_del_pc_pasa_a_tarjetas_sin_perder_columnas(self):
        ref = next(r for r, expr in self.consultas('Detalle') if expr == 'probe_success')
        out = self.dibujo(self.DATOS, 'Detalle', [{'refId': ref, 'fields': [
            columna('Time', 'time', [1, 1]), columna('web', 'string', ['bien.example', 'mal.example']),
            columna('ruta', 'string', ['NPM', 'Internet']), columna('job', 'string', ['x', 'x']),
            columna('Value #' + ref, 'number', [1, 0])]}])
        block = out[out.index('Sondas · estado actual'):]
        for text in ('bien.example', 'mal.example', 'NPM', 'Internet', 'Activo', 'Caído'):
            self.assertIn(text, block)
        self.assertRegex(block, r'class="placa bad">Caído')
        self.assertNotIn('Value', block)

    def test_una_lista_de_nombre_y_valor_pasa_a_barras_ordenadas(self):
        ref = next(r for r, expr in self.consultas('Detalle') if expr == 'infra_disk')
        series = [{'refId': ref, 'fields': [columna('Time', 'time', [1]), columna('Value', 'number', [v], n, maquina=n)]}
                  for n, v in (('poco', 12.34), ('lleno', 91))]
        out = self.dibujo(self.DATOS, 'Detalle', series)
        block = out[out.index('Disco raíz'):]
        self.assertLess(block.index('lleno'), block.index('poco'))
        self.assertIn('91,0 %', block)
        self.assertIn('class="bad" style="width:91.0%"', block)

    def test_una_cifra_conserva_su_formato_y_su_color(self):
        ref = next(r for r, expr in self.consultas('Detalle') if expr == 'count(probe_success)')
        out = self.dibujo(self.DATOS, 'Detalle', [{'refId': ref, 'fields': [
            columna('Time', 'time', [1]), columna('Value', 'number', [4])]}])
        self.assertRegex(out, r'class="dato [^"]*good[^"]*"[^>]*>\s*<span>Webs operativas</span><b>4</b>')

    # --- ir y volver
    def salto(self, ancho, search='', guardado=None, page='infra-inicio'):
        code = (atalaya.ui('base.js') + "const PAGE = '%s';\n" % page + atalaya.ui('cabecera.js') + """
const store = new Map(%s), went = [];
const win = {innerWidth: %d, location: {search: '%s', replace: u => went.push(u)}, sessionStorage: {
  getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: k => store.delete(k)}};
saltoMovil(win);
process.stdout.write(went.join() + '|' + [...store.keys()].join());""" % (json.dumps([['atalaya-escritorio', '1']] if guardado else []), ancho, search))
        return subprocess.run(['node', '-e', code], capture_output=True, text=True, encoding='utf-8', check=True).stdout

    def test_solo_salta_el_resumen_y_solo_en_un_telefono(self):
        self.assertEqual(self.salto(390), '/d/infra-movil?kiosk|')
        self.assertEqual(self.salto(390, '?escritorio=1'), '|atalaya-escritorio')
        self.assertEqual(self.salto(390, guardado=True), '|atalaya-escritorio')
        self.assertEqual(self.salto(390, '?dtab=Detalle'), '|')

    def test_una_ventana_estrecha_del_pc_sigue_en_el_pc(self):
        for page in ('inicio', 'servicios', 'pve', 'npm', 'cloudflare', 'seguridad', 'agentes'):
            for ancho in (760, 900, 1023, 1024, 1400):
                self.assertEqual(self.salto(ancho, page='infra-' + page), '|', page)

    def test_la_cabecera_del_pc_no_gana_botones_por_la_vista_movil(self):
        code = ('globalThis.window = {innerWidth: 1400, sessionStorage: {getItem: () => "1"}, location: {search: ""}};\n'
                + "const PAGE = 'infra-pve';\n" + atalaya.ui('base.js') + atalaya.ui('pulso.js') + atalaya.ui('cabecera.js')
                + 'process.stdout.write(render({}, h));')
        out = subprocess.run(['node', '-e', code], capture_output=True, text=True, encoding='utf-8', check=True).stdout
        self.assertNotIn('infra-movil', out)
        self.assertNotIn('Vista móvil', out)


def ajusta(panel, timing=None, desc='', kind=None, **query):
    """Cambia de un panel de prueba lo que grafana_panel deja por defecto."""
    data = panel['spec']['data']['spec']
    data['queryOptions'] = timing or {}
    panel['spec']['description'] = desc
    for item in data['queries']:
        item['spec']['query']['spec'].update(query)
        if kind:
            item['spec']['query']['group'] = kind
    return panel


TALLER = [
    ('cifras', 0, 0, 24, 5, atalaya.cifras(
        atalaya.cifra('Te esperan', atalaya.de('Te esperan'), alert='warn', icon='bolt'),
        atalaya.cifra('Críticas', atalaya.de('Críticas'), alert='bad', icon='shield'),
        atalaya.cifra('Altas', atalaya.de('Altas'), alert='warn', icon='shield'),
        atalaya.cifra('Repasos', atalaya.de('Último repaso'), falta=True, icon='spark', nota='en las últimas 26 h'))),
    ('dependencias', 8, 5, 16, 14, atalaya.lista(
        'Qué hacer primero', atalaya.de('Qué hacer primero  /  Dependencias con fallos conocidos'),
        nombre=['nombre', 'proyecto', 'parte'], detalle=['severidad', 'actual', 'ultima', 'arreglo'],
        tono='severidad', tonos=atalaya.SEV, orden='orden', icon='shield', vacio='Sin dependencias con fallos'))]


class MovilSecciones(unittest.TestCase):
    """Las otras seis secciones en el teléfono, a partir de sus paneles de PC."""

    FICHA = {'ficha': HOSTS}

    def doc(self, *panels, uid='infra-agentes', variables=(), extra=()):
        """Una sección con «Panorama», como la deja el instalador, y «Hoy» con estos paneles."""
        cells, elements = [], {}
        for number, item in enumerate(panels):
            name = 'panel-%d' % number
            item['spec']['id'] = number + 1
            elements[name] = item
            cells.append({'kind': 'GridLayoutItem', 'spec': {'x': 0, 'y': number, 'width': 24, 'height': 1,
                                                             'element': {'kind': 'ElementReference', 'name': name}}})
        tab = {'kind': 'TabsLayoutTab', 'spec': {'title': 'Hoy', 'layout': {'kind': 'GridLayout', 'spec': {'items': cells}}}}
        doc = {'metadata': {'name': uid}, 'spec': {
            'title': '08 · Agentes', 'elements': elements, 'variables': list(variables), 'links': [],
            'timeSettings': {'from': 'now-26h', 'to': 'now', 'autoRefresh': '30s'},
            'layout': {'kind': 'TabsLayout', 'spec': {'tabs': [tab, *extra]}}}}
        return atalaya.delante(doc, uid, atalaya.PAGINAS.get(uid, TALLER))

    def panel(self, doc, vista='Hoy'):
        out = atalaya.movil(doc)
        tab = next(t for t in out['spec']['layout']['spec']['tabs'] if t['spec']['title'] == vista)
        return out['spec']['elements'][tab['spec']['layout']['spec']['items'][0]['spec']['element']['name']]['spec']

    def dibujo(self, doc, frames=None, vista='Hoy', D=None, url=''):
        """frames: {consulta: [columnas de cada tabla]}."""
        panel = self.panel(doc, vista)
        refs = {q['spec']['query']['spec']['expr']: q['spec']['refId'] for q in panel['data']['spec']['queries']}
        series = [{'refId': refs[expr], 'fields': [dict(c, name=c['name'].replace('Value #A', 'Value #' + refs[expr])) for c in cols]}
                  for expr, tables in (frames or {}).items() for cols in tables]
        code = panel['vizConfig']['spec']['options']['afterRender'].replace(atalaya.BOOT_MOVIL, '')
        code += ('\nconst x = JSON.parse(require("fs").readFileSync(0)); const D = {...h.read(x.series), ...x.D};'
                 'process.stdout.write(armazon(D, render(D, h, x.series, false, x.url), PERIODO, false, x.url) + "\\n@@" + cuerpos.map(f => f()).join("\\n@@"));')
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / 'panel.js'
            script.write_text(code, encoding='utf-8')
            done = subprocess.run(['node', str(script)], input=json.dumps({'D': self.FICHA if D is None else D, 'series': series, 'url': url}),
                                  text=True, encoding='utf-8', capture_output=True)
        if done.returncode:
            raise AssertionError(done.stderr[-1500:])
        self.assertNotIn('NaN', done.stdout)
        self.assertNotIn('undefined', done.stdout)
        return done.stdout

    # --- transformaciones de Grafana
    def test_une_varias_consultas_en_una_ficha_por_proyecto(self):
        tabla = grafana_panel('table', 'Estado por proyecto', [('A', 'criticas'), ('B', 'altas')], [
            ('labelsToFields', {}), ('merge', {}), ('organize', {'excludeByName': {'Time': True}, 'indexByName': {},
             'renameByName': {'proyecto': 'Proyecto', 'Value #A': 'Críticas', 'Value #B': 'Altas'}})])
        fila = lambda v, **l: [columna('Time', 'time', [1]), columna('Value', 'number', [v], **l)]
        out = self.dibujo(self.doc(tabla), {'criticas': [fila(3, proyecto='taller'), fila(0, proyecto='almacen')],
                                            'altas': [fila(7, proyecto='almacen'), fila(5, proyecto='taller')]})
        cards = re.findall(r'<li data-fila.*?</li>', out, re.S)
        self.assertEqual(len(cards), 2)
        self.assertRegex(cards[0], r'(?s)taller.*Críticas</dt><dd>3<.*Altas</dt><dd>5<')
        self.assertRegex(cards[1], r'(?s)almacen.*Críticas</dt><dd>0<.*Altas</dt><dd>7<')

    def test_una_ficha_sin_segundo_nombre_ensena_sus_primeros_valores(self):
        tabla = grafana_panel('table', 'Recursos', [('A', 'x')], (), {}, [('CPU', {'unit': 'percent'})])
        out = self.dibujo(self.doc(tabla), {'x': [[columna('Equipo', 'string', ['taller']), columna('CPU', 'number', [7]),
                                                   columna('Contenedores', 'number', [3]), columna('Paquetes', 'number', [62])]]})
        self.assertRegex(out, r'(?s)<summary><div><b>taller</b><span>CPU 7,0 % · Contenedores 3</span>')
        self.assertIn('<dt>Paquetes</dt><dd>62</dd>', out)

    def test_en_la_ficha_manda_el_nombre_y_no_el_numero(self):
        uso = {'unit': 'percent', 'custom.cellOptions': {'type': 'color-text'}, 'color': {'mode': 'thresholds'},
               'thresholds': {'steps': [{'value': None, 'color': '#0aac23'}, {'value': 90, 'color': '#dc3c3d'}]}}
        tabla = grafana_panel('table', 'Máquinas', [('A', 'x')], (), {}, [('CPU', uso)])
        out = self.dibujo(self.doc(tabla), {'x': [[columna('ID', 'string', ['lxc/108']), columna('Nombre', 'string', ['taller']),
                                                   columna('CPU', 'number', [93])]]})
        self.assertRegex(out, r'(?s)<summary><div><b>taller</b><span>lxc/108</span></div></summary>')     # la CPU no es un estado
        self.assertIn('<dt>CPU</dt><dd class="bad">93,0 %</dd>', out)

    def test_un_numero_de_color_dice_que_cuenta_y_no_sirve_de_filtro(self):
        rojo = {'custom.cellOptions': {'type': 'pill'}, 'color': {'mode': 'thresholds'}, 'thresholds': {'steps': [
            {'value': None, 'color': 'text'}, {'value': 1, 'color': '#dc3c3d'}]}}
        tabla = grafana_panel('table', 'Por contenedor', [('A', 'x')], (), {}, [
            ('Críticos', rojo), ('Instalada', {'custom.cellOptions': {'type': 'pill'}})])
        out = self.dibujo(self.doc(tabla), {'x': [[columna('Equipo', 'string', ['ct%d' % n for n in range(6)]),
            columna('Objetivo', 'string', ['app'] * 6), columna('Críticos', 'string', ['9', '8', '7', '6', '5', '0']),
            columna('Instalada', 'string', ['1.4.%d' % n for n in range(6)])]]})
        self.assertIn('<b>ct0</b><span>app · <em class="bad">Críticos 9</em></span>', out)
        self.assertNotIn('data-filtro', out)
        self.assertIn('<dt>Instalada</dt><dd>1.4.0</dd>', out)      # sin color no es un estado: va dentro, con su nombre

    def test_un_enlace_a_secas_se_ofrece_una_sola_vez_y_con_su_texto(self):
        ver = [{'type': 'regex', 'options': {'pattern': 'https://.+', 'result': {'text': 'Ver en GitHub'}}}]
        tabla = grafana_panel('table', 'Te esperan', [('A', 'x')], (), {}, [
            ('GitHub', {'links': [{'title': 'Abrir', 'url': '${__value.raw}'}], 'mappings': ver})])
        out = self.dibujo(self.doc(tabla), {'x': [[columna('Proyecto', 'string', ['taller']), columna('Qué falta', 'string', ['Integrar']),
                                                   columna('GitHub', 'string', ['https://github.example/pr/7'])]]})
        self.assertRegex(out, r'class="abrir" href="https://github.example/pr/7"[^>]*>Ver en GitHub</a>')
        self.assertEqual(out.count('Ver en GitHub'), 1)

    def test_las_columnas_internas_del_registro_no_se_ensenan(self):
        tabla = grafana_panel('table', 'Rechazos', [('A', 'x')], [('extractFields', {'source': 'Line', 'format': 'json', 'replace': False}),
                              ('organize', {'excludeByName': {'Line': True}, 'indexByName': {}, 'renameByName': {'ip': 'IP'}})])
        out = self.dibujo(self.doc(tabla), {'x': [[columna('labels', 'other', [{'job': 'npm'}]), columna('Time', 'time', [1]),
            columna('Line', 'string', ['{"ip": "203.0.113.9"}']), columna('tsNs', 'string', ['17000']), columna('id', 'string', ['ab_c'])]]})
        self.assertIn('<b>203.0.113.9</b>', out)
        for text in ('[object', 'tsNs', '17000', 'ab_c'):
            self.assertNotIn(text, out)

    def test_la_regla_que_oculta_las_pestanas_de_grafana_va_suelta(self):
        # Con varios selectores separados por coma, Emotion no resuelve «&» entre paréntesis y la regla no sale del panel.
        reglas = [r.split('{')[0].strip() for r in re.sub(r'(?s)/\*.*?\*/', '', atalaya.estilos(movil=True)).split('}')]
        fuera = [r for r in reglas if '(&' in r]
        self.assertEqual(fuera[0], 'body:has(&) div:has(>[role="tablist"])')
        self.assertGreater(len(fuera), 1)
        for regla in fuera:
            self.assertNotIn(',', regla)
        # Lo demás que cambia de Grafana, solo a pantalla completa.
        self.assertTrue(all(r.startswith('body:has(& .pleno)') for r in fuera[1:]), fuera)
        self.assertEqual([r for r in reglas if r and not r.startswith(('.at.movil', '@', 'body:has(&', 'from', 'to', '50%')) and '.at.movil' not in r], [])

    def test_al_ordenar_lo_que_no_tiene_dato_va_al_final(self):
        tabla = grafana_panel('table', 'Recursos', [('A', 'x')], sortBy=[{'displayName': 'Disco', 'desc': True}])
        out = self.dibujo(self.doc(tabla), {'x': [[columna('Equipo', 'string', ['vacio', 'medio', 'lleno']), columna('Disco', 'number', [None, 50, 90])]]})
        self.assertEqual(re.findall(r'<b>(vacio|medio|lleno)</b>', out), ['lleno', 'medio', 'vacio'])

    def test_saca_los_campos_de_cada_linea_del_registro(self):
        tabla = grafana_panel('table', 'Detalle', [('A', 'registro')], [
            ('extractFields', {'source': 'Line', 'format': 'json', 'replace': True}),
            ('convertFieldType', {'conversions': [{'targetField': 'fecha', 'destinationType': 'time'}]}),
            ('organize', {'excludeByName': {'regla': True}, 'indexByName': {'fecha': 0, 'ip': 1, 'ruta': 2},
                          'renameByName': {'fecha': 'Hora', 'ip': 'IP', 'ruta': 'Ruta'}})], {},
            [('IP', {'links': [{'title': 'Consultar IP', 'url': 'https://ip.example/${__value.raw}', 'targetBlank': True}]})])
        out = self.dibujo(self.doc(tabla), {'registro': [[columna('Time', 'time', [1, 2]), columna('Line', 'string', [
            json.dumps({'fecha': '2026-12-22T10:05:00Z', 'ip': '203.0.113.9', 'ruta': '/.env', 'regla': 'secreta'}), 'no es json'])]]})
        self.assertIn('203.0.113.9', out)
        self.assertIn('/.env', out)
        self.assertIn('22/12', out)
        self.assertIn('href="https://ip.example/203.0.113.9" target="_blank" rel="noopener"', out)
        self.assertNotIn('secreta', out)

    def test_una_cifra_por_etiqueta_lleva_su_nombre(self):
        cifra = grafana_panel('stat', 'Críticas por repo', [('A', 'criticas')], [('labelsToFields', {}), ('merge', {})],
                              {'displayName': '${__data.fields.proyecto}', 'decimals': 0}, textMode='value_and_name',
                              reduceOptions={'calcs': [], 'values': True})
        fila = lambda v, **l: [columna('Time', 'time', [1]), columna('Value', 'number', [v], **l)]
        out = self.dibujo(self.doc(cifra), {'criticas': [fila(3, proyecto='taller'), fila(1, proyecto='almacen')]})
        self.assertRegex(out, r'<span>taller</span><b>3</b>')
        self.assertRegex(out, r'<span>almacen</span><b>1</b>')

    def test_una_cifra_con_limite_ensena_solo_la_primera(self):
        cifra = grafana_panel('stat', 'País que más ataca', [('A', 'paises')], [('labelsToFields', {}), ('merge', {})],
                              {'displayName': '${__data.fields.pais}'}, textMode='value_and_name',
                              reduceOptions={'calcs': [], 'values': True, 'limit': 1})
        fila = lambda v, **l: [columna('Time', 'time', [1]), columna('Value', 'number', [v], **l)]
        out = self.dibujo(self.doc(cifra), {'paises': [fila(9, pais='Francia'), fila(2, pais='Chile')]})
        self.assertIn('Francia', out)
        self.assertNotIn('Chile', out)

    # --- dibujos que en el PC son gráficos
    def test_un_medidor_es_una_cifra_con_su_barra(self):
        uso = grafana_panel('gauge', 'CPU del nodo', [('A', 'cpu')], (), {'unit': 'percent', 'min': 0, 'max': 100, 'decimals': 1,
            'color': {'mode': 'thresholds'}, 'thresholds': {'steps': [{'value': None, 'color': '#0aac23'}, {'value': 90, 'color': '#dc3c3d'}]}})
        out = self.dibujo(self.doc(uso), {'cpu': [[columna('Time', 'time', [1]), columna('Value', 'number', [93.4])]]})
        self.assertRegex(out, r'(?s)class="dato [^"]*bad[^"]*"[^>]*>\s*<span>CPU del nodo</span><b>93,4 %</b>.*?width:93.4%')

    def test_las_barras_apiladas_dicen_cada_parte(self):
        apiladas = grafana_panel('barchart', 'Fallos por proyecto', [('A', 'criticas'), ('B', 'altas')], [
            ('labelsToFields', {}), ('merge', {}), ('organize', {'excludeByName': {'Time': True}, 'indexByName': {},
             'renameByName': {'proyecto': 'Proyecto', 'Value #A': 'Crítica', 'Value #B': 'Alta'}})], {'decimals': 0},
            [('Crítica', {'color': {'mode': 'fixed', 'fixedColor': '#dc3c3d'}})], xField='Proyecto', stacking='normal')
        fila = lambda v, **l: [columna('Time', 'time', [1]), columna('Value', 'number', [v], **l)]
        out = self.dibujo(self.doc(apiladas), {'criticas': [fila(1, proyecto='taller')], 'altas': [fila(3, proyecto='taller')]})
        self.assertRegex(out, r'(?s)<span>taller</span><b>4</b>.*width:25.0%;background:#FF453A.*width:75.0%')
        self.assertIn('Crítica 1 · Alta 3', out)

    def test_una_tarta_lleva_su_leyenda_con_valores(self):
        tarta = grafana_panel('piechart', 'Gravedad', [('A', 'c'), ('B', 'a')], (), {'decimals': 0})
        tarta['spec']['vizConfig']['spec']['fieldConfig']['overrides'] = [
            {'matcher': {'id': 'byFrameRefID', 'options': ref}, 'properties': [{'id': 'displayName', 'value': name}]}
            for ref, name in (('A', 'Crítica'), ('B', 'Alta'))]
        dato = lambda v: [[columna('Time', 'time', [1]), columna('Value', 'number', [v])]]
        out = self.dibujo(self.doc(tarta), {'c': dato(1), 'a': dato(3)})
        self.assertRegex(out, r'(?s)Crítica\s*<b>1 <small>25 %</small></b>.*Alta\s*<b>3 <small>75 %</small></b>')

    def test_un_mapa_es_una_lista_de_paises_por_su_nombre(self):
        mapa = grafana_panel('geomap', 'Desde dónde', [('A', 'paises')], [('labelsToFields', {})], {'decimals': 0})
        fila = lambda v, **l: [columna('Time', 'time', [1]), columna('Value', 'number', [v], **l)]
        out = self.dibujo(self.doc(mapa), {'paises': [fila(2, pais='FR'), fila(8, pais='US'), fila(1, pais='T1')]})
        self.assertLess(out.index('Estados Unidos'), out.index('Francia'))
        self.assertIn('T1', out)

    def test_una_curva_con_muchas_series_no_esconde_ninguna(self):
        curva = grafana_panel('timeseries', 'CPU por contenedor', [('A', 'cpu')], (), {'unit': 'percent'})
        frames = [[columna('Time', 'time', [1, 60001]), columna('Value', 'number', [n, n], 'app%d' % n)] for n in range(1, 9)]
        out = self.dibujo(self.doc(curva), {'cpu': frames})
        for n in range(1, 9):
            self.assertIn('app%d' % n, out)

    def test_una_curva_usa_su_unidad_y_su_color(self):
        curva = grafana_panel('timeseries', 'Red', [('A', 'red')], (), {'unit': 'Bps', 'color': {'mode': 'fixed', 'fixedColor': '#dc3c3d'}})
        out = self.dibujo(self.doc(curva), {'red': [[columna('Time', 'time', [1, 60001]), columna('Value', 'number', [10, 2500000], 'Entrada')]]})
        self.assertIn('2,5 MB/s', out)
        self.assertIn('stroke="#FF453A"', out)

    # --- «Panorama»
    def test_panorama_ensena_las_mismas_tarjetas_que_el_pc(self):
        doc = self.doc(grafana_panel('stat', 'Críticas', [('A', 'criticas')]), grafana_panel('stat', 'Altas', [('A', 'altas')]),
                       grafana_panel('table', 'Qué hacer primero  /  Dependencias con fallos conocidos', [('A', 'dependencias')]))
        tarjeta = lambda v: [[columna('Time', 'time', [1]), columna('Value', 'number', [v])]]
        out = self.dibujo(doc, {'criticas': tarjeta(4), 'altas': tarjeta(0), 'dependencias': [[columna('Time', 'time', [1]), columna(
            'Value', 'number', [1], nombre='lib', proyecto='taller', severidad='crítica', actual='1.0', ultima='1.1')]]}, 'Panorama')
        self.assertRegex(out, r'class="dato [^"]*bad[^"]*"[^>]*>\s*<span>Críticas</span><b>4</b>')
        self.assertRegex(out, r'class="dato *"[^>]*>\s*<span>Altas</span><b>0</b>')
        self.assertRegex(out, r'(?s)<li class="bad".*lib · taller.*crítica · 1.0 · 1.1')
        self.assertEqual(out.count('<nav class="barra"'), 1)         # la cabecera del PC no se repite

    def test_cada_seccion_tiene_su_vista_con_todas_sus_subpestanas(self):
        for uid in atalaya.PAGINAS:
            doc = self.doc(grafana_panel('stat', 'Críticas', [('A', 'x')]), uid=uid)
            out = atalaya.movil(doc)
            self.assertEqual(out['metadata']['name'], uid.replace('infra', 'infra-movil'))
            self.assertEqual([t['spec']['title'] for t in out['spec']['layout']['spec']['tabs']], ['Panorama', 'Hoy'])

    EQUIPOS = dict(MAPA, h_doc=MAPA['docker'], h_web=MAPA['up'], disco=[serie(63, equipo='ct-108'), serie(20, equipo='npm')],
                   todo=[serie(2, que='El equipo no informa', donde='prueba', detalle='hace 9 min')],
                   cpue=[serie(7, nombre='Reservas', values=[6, 7], ts=[0, 60000]), serie(30, nombre='proxy')],
                   rame=[serie(41, nombre='Reservas'), serie(12, nombre='proxy')])

    def equipos(self, url=''):
        return self.dibujo(self.doc(grafana_panel('stat', 'Suelta', [('A', 'x')]), uid='infra-servicios'), D=self.EQUIPOS, vista='Panorama', url=url)

    def test_cada_equipo_se_despliega_con_todo_lo_suyo(self):
        out = self.equipos()
        card = out[out.index('data-k="equipo ct-108"'):]
        card = card[:card.index('</details>')]
        for text in ('<summary', 'Reservas', '7 %', '41 %', '63 %', '198.51.100.11', 'CT 108', 'db', 'reservas.example',
                     '/d/infra-movil-servicios?kiosk&amp;dtab=Inventario&amp;var-equipo=ct-108'):
            self.assertIn(text, card)
        self.assertLess(out.index('Sin señal desde hace 9 min'), out.index('data-lista="En línea"'))      # lo que falla, primero
        self.assertRegex(out, r'(?s)data-lista="Sin agente".*Viejo.*Apagado')

    def test_los_equipos_se_ordenan_por_estado_cpu_ram_y_disco(self):
        out = self.equipos()
        campo = re.search(r'<select data-orden.*?</select>', out, re.S)[0]
        self.assertEqual(re.findall(r'value="(\w+)"', campo), ['estado', 'cpu', 'ram', 'disco'])
        self.assertRegex(out, r'data-nombre="Reservas" data-estado="0" data-cpu="7" data-ram="41" data-disco="63"')
        css = atalaya.ui('movil.css')
        for clave in ('estado', 'cpu', 'ram', 'disco'):
            self.assertIn('data-m="%s"' % clave, out)
            self.assertIn('ul[data-ver=%s] [data-m=%s]' % (clave, clave), css)

    def test_al_ordenar_manda_el_uso_y_sin_dato_va_al_final(self):
        code = atalaya.ui('base.js') + "const PAGE = '', VISTA = '';\n" + atalaya.ui('tactil.js') + """
const equipos = [{nombre: 'taller', ram: '12', estado: '0'}, {nombre: 'almacen', ram: '9.5', estado: '2'}, {nombre: 'sin', ram: 'NaN', estado: '1'}];
const por = clave => [...equipos].sort((a, b) => comparaOrden(clave, a, b)).map(e => e.nombre).join();
process.stdout.write(por('ram') + '|' + por('estado'));"""
        out = subprocess.run(['node', '-e', code], capture_output=True, text=True, encoding='utf-8', check=True).stdout
        self.assertEqual(out, 'taller,almacen,sin|almacen,sin,taller')

    def test_un_solo_equipo_elegido_se_abre_solo(self):
        out = self.equipos('?var-equipo=ct-108')
        self.assertEqual(re.findall(r'<details data-k="equipo ([^"]+)" open', out), ['ct-108'])
        self.assertNotIn('data-k="equipo npm"', out)

    def test_seguridad_dice_que_hacer_primero_y_no_falla_si_falta_una_tarjeta(self):
        cartas = [{'label': n, 'ref': r, 'unit': '', 'dec': 0} for n, r in (('Críticos', 'a'), ('Altos', 'b'), ('Con arreglo', 'c'),
                                                                            ('Urgentes', 'd'), ('Explotados', 'e'), ('Probables', 'f'))]
        cifras = lambda n: {'tipo': 'panorama', 'titulo': '', 'cfg': {'tipo': 'cifras', 'cards': cartas[:n]}}
        pedidas = []
        take = lambda q, ref='': pedidas.append(ref) or ref
        self.assertEqual(atalaya.movil_seguridad([cifras(6)], take)[0]['tipo'], 'seguridad')
        self.assertEqual(atalaya.movil_seguridad([cifras(4)], take), [cifras(4)])
        self.assertEqual(atalaya.movil_equipos([cifras(0)], take)[0]['cfg']['cards'], [])

    def test_loki_responde_de_una_vez_y_no_dia_a_dia(self):
        """Grafana trocea por días las consultas de Loki con histórico y las pide en fila: en el teléfono, segundos."""
        def loki(tipo, expr):
            panel = grafana_panel('timeseries', expr, [('A', expr)])
            consulta = panel['spec']['data']['spec']['queries'][0]['spec']['query']
            consulta['group'] = 'loki'
            consulta['spec'] = {'expr': expr, 'queryType': tipo} if tipo else {'expr': expr}
            return panel
        antes = self.doc(loki('range', 'rango'), loki('instant', 'suelta'), loki('', 'sin-tipo'), grafana_panel('stat', 'P', [('A', 'prom')]))
        copia = json.dumps(antes)
        panel = self.panel(antes)
        nombres = {q['spec']['query']['spec']['expr']: q['spec']['refId'] for q in panel['data']['spec']['queries']}
        self.assertIn('do-not-chunk', nombres['rango'])
        self.assertIn('do-not-chunk', nombres['sin-tipo'])
        self.assertNotIn('do-not-chunk', nombres['suelta'] + nombres['prom'])
        bloques = re.search(r'^const BLOQUES = (.*);$', panel['vizConfig']['spec']['options']['afterRender'], re.M)[1]
        self.assertEqual({b['titulo']: b['refs'][0][0] for b in json.loads(bloques)}['rango'], nombres['rango'])
        self.assertEqual(json.dumps(antes), copia)                  # las del PC siguen con su nombre

    def test_al_cambiar_de_sitio_se_ensena_lo_ultimo_que_se_vio_si_vale(self):
        code = atalaya.ui('base.js') + "const PAGE = 'infra-pve', VISTA = 'Nodo', VISTAS = ['Panorama', 'Nodo'], PERIODO = '', FIJO = '', FILTROS = [];\n" + atalaya.ui('tactil.js') + atalaya.ui('armazon.js') + """
const base = 'https://x/d/infra-movil-pve/slug?kiosk=true&dtab=Nodo&from=now-24h&var-a=1', ya = 1e9;
const va = url => destino(url, base);
const foto = (mas = {}) => ({cuando: ya - 60e3, limpio: true, con: '', ...mas});
const vale = (url, f, con = '') => { const d = va(url); return !!fotoDe({[d.uid + '|' + d.vista]: f}, d, 'infra-movil-pve', con, ya); };
process.stdout.write(JSON.stringify({
  barra: va('/d/infra-movil-npm?kiosk'), fila: va('/d/infra-movil-npm?kiosk&dtab=Lo-que-pasa&var-web=x'), fuera: va('/d/infra-pve?escritorio=1'), otra: va('https://otra.example/d/infra-movil'),
  misma: va('/d/infra-movil-pve?kiosk&dtab=Nodo&var-a=2'),
  reciente: vale('/d/infra-movil-npm?kiosk', foto()), vieja: vale('/d/infra-movil-npm?kiosk', foto({cuando: ya - 16 * 60e3})),
  filtrada: vale('/d/infra-movil-npm?kiosk', foto({limpio: false})), enlace: vale('/d/infra-movil-npm?kiosk&dtab=X&var-web=x', foto()),
  sub: vale('/d/infra-movil-pve?kiosk&dtab=Panorama', foto({con: 'var-a=1'}), 'var-a=1'), subotra: vale('/d/infra-movil-pve?kiosk&dtab=Panorama', foto({con: 'var-a=2'}), 'var-a=1'),
  nunca: vale('/d/infra-movil-npm?kiosk', undefined),
  con: condiciones('?kiosk=true&dtab=Nodo&refresh=1m&var-b=2&from=now-24h&timezone=browser') === condiciones('?from=now-24h&var-b=2&dtab=Otra')}));"""
        out = json.loads(subprocess.run(['node', '-'], input=code, capture_output=True, text=True, encoding='utf-8', check=True).stdout)
        self.assertEqual(out['barra'], {'uid': 'infra-movil-npm', 'vista': '', 'suelto': True})
        self.assertEqual(out['fila'], {'uid': 'infra-movil-npm', 'vista': 'Lo-que-pasa', 'suelto': False})
        for clave in ('fuera', 'otra', 'misma'):                    # al PC, a otra web o a donde ya se está: sin puente
            self.assertIsNone(out[clave], clave)
        self.assertEqual({k: out[k] for k in ('reciente', 'vieja', 'filtrada', 'enlace', 'sub', 'subotra', 'nunca', 'con')},
                         {'reciente': True, 'vieja': False, 'filtrada': False, 'enlace': False, 'sub': True, 'subotra': False, 'nunca': False, 'con': True})

    def test_el_titulo_no_se_monta_sobre_el_logo_al_empezar_a_bajar(self):
        code = "const PAGE = '', VISTA = '', VISTAS = [], PERIODO = '', FIJO = '', FILTROS = [];\n" + ''.join(map(atalaya.ui, ('base.js', 'tactil.js', 'armazon.js'))) + """
const puestas = y => { const c = []; asomar({classList: {toggle: (k, si) => si && c.push(k)}}, y); return c.join('+'); };
process.stdout.write([0, 20, 60].map(puestas).join('|'));"""
        out = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(out.stdout, '|movido|movido+bajado', out.stderr[-300:])
        self.assertIn('.at.movil.movido .cima::before{opacity:1}', atalaya.ui('movil.css'))

    def test_el_menu_deja_ver_lo_que_hay_detras(self):
        css = atalaya.ui('movil.css')
        barra = re.search(r'\.at\.movil \.barra\{([^}]*)\}', css)[1]
        fondo = [float(a) for a in re.findall(r'rgba\(\d+,\d+,\d+,([.\d]+)\)', barra)]
        self.assertTrue(fondo and max(fondo) <= .15, fondo)
        self.assertRegex(barra, r'(?<!-)backdrop-filter:blur\((\d|1[0-2])px\)')
        self.assertIn('-webkit-backdrop-filter', barra)
        self.assertRegex(css, r'\.at\.movil \.barra b\{[^}]*text-shadow')

    def test_grafana_pide_guiones_en_las_subpestanas_con_espacios(self):
        code = atalaya.ui('base.js') + "const PAGE = 'infra-pve', VISTA = '';\n" + atalaya.ui('tactil.js') + """
process.stdout.write([enlaceMovil('/d/infra-pve?dtab=Red%20y%20disco&var-a=b%20c'), enlaceMovil('/d/infra-pve?dtab=Lo+que+pasa'), pestana('Red y disco')].join('|'));"""
        out = subprocess.run(['node', '-e', code], capture_output=True, text=True, encoding='utf-8', check=True).stdout
        self.assertEqual(out, '/d/infra-movil-pve?kiosk&dtab=Red-y-disco&var-a=b%20c|/d/infra-movil-pve?kiosk&dtab=Lo-que-pasa|Red-y-disco')
        armazon = atalaya.ui('armazon.js')
        self.assertEqual(re.findall(r'\{dtab: (?!pestana\()[^}]*\}', armazon), [])
        self.assertIn("['dtab', pestana(VISTA)]", armazon)
        doc = self.doc(grafana_panel('stat', 'X', [('A', 'x')]))
        doc['spec']['layout']['spec']['tabs'][1]['spec']['title'] = 'Red y disco'
        self.assertIn('/d/infra-agentes?escritorio=1&amp;dtab=Red-y-disco"', self.dibujo(doc, vista='Red y disco'))

    def test_muchas_subpestanas_van_en_un_desplegable_y_pocas_en_un_segmentado(self):
        tabs = lambda n: [{'kind': 'TabsLayoutTab', 'spec': {'title': 'Otra %d' % i, 'layout': {'kind': 'GridLayout', 'spec': {'items': []}}}} for i in range(n)]
        cifra = lambda: grafana_panel('stat', 'X', [('A', 'x')])
        pocas, muchas = self.dibujo(self.doc(cifra(), extra=tabs(1))), self.dibujo(self.doc(cifra(), extra=tabs(3)))
        self.assertEqual(pocas.count('data-vista="'), 3)
        self.assertNotIn('data-vistas', pocas)
        self.assertNotIn('data-vista="', muchas)
        self.assertEqual(len(re.findall(r'<option', re.search(r'<select data-vistas.*?</select>', muchas, re.S)[0])), 5)

    def test_los_desplegables_usan_la_hoja_de_atalaya_y_no_la_del_telefono(self):
        # La lista gris de Android no se puede vestir: el campo guarda el valor, pero quien responde al dedo es su rótulo.
        self.assertRegex(atalaya.ui('movil.css'), r'\.at\.movil label select\{[^}]*pointer-events:none')
        page = self.dibujo(self.doc(grafana_panel('stat', 'X', [('A', 'x')])))
        self.assertEqual(page.count('id="hoja-elegir"'), 1)

    def test_la_hoja_de_elegir_marca_la_puesta_y_escapa_los_textos(self):
        code = (atalaya.ui('base.js') + "const PAGE = '', VISTA = '', VISTAS = [], PERIODO = '';\n" + atalaya.ui('tactil.js') + atalaya.ui('armazon.js')
                + "\nprocess.stdout.write(opciones('Vista', [['a', 'Panorama'], ['b\"', '<Detalle>']], 'b\"'));")
        out = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(out.returncode, 0, out.stderr[-600:])
        self.assertIn('<h2>Vista</h2>', out.stdout)
        self.assertEqual(out.stdout.count('role="option"'), 2)
        self.assertRegex(out.stdout, r'aria-selected="false" data-opcion="a"')
        self.assertRegex(out.stdout, r'class="on" aria-selected="true" data-opcion="b&quot;"><b>&lt;Detalle&gt;</b><svg')

    def test_al_refrescar_el_rotulo_sigue_diciendo_el_filtro_puesto(self):
        code = (atalaya.ui('base.js') + "const PAGE = '', VISTA = '', VISTAS = [], PERIODO = '';\n" + atalaya.ui('tactil.js') + atalaya.ui('armazon.js') + '''
const lista = valores => { const rotulo = {textContent: 'Todos'}, campo = {value: '', options: valores.map(v => ({value: v, textContent: v || 'Todos'})),
    add(o) { this.options.push(o); }, closest: () => ({querySelector: () => rotulo})};
  return {rotulo, campo, dataset: {lista: 'Webs'}, ownerDocument: {createElement: () => ({})}, querySelector: () => campo}; };
const prueba = (valores, listas) => { const l = lista(valores); recordar(l, {listas}); return l.rotulo.textContent + '/' + l.campo.value; };
process.stdout.write([prueba(['', 'Caído'], {Webs: {filtro: 'Caído'}}), prueba(['', 'Activo'], {Webs: {filtro: 'Caído'}}), prueba(['', 'Caído'], {})].join());''')
        out = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, encoding='utf-8')
        # Aunque ya no quede ninguna fila así, el filtro sigue puesto y hay que decirlo.
        self.assertEqual(out.stdout, 'Caído/Caído,Caído/Caído,Todos/', out.stderr[-600:])

    def test_hay_un_solo_buscador_por_pagina(self):
        cols = [[columna(k, 'string', ['%s%d' % (k, i) for i in range(30)]) for k in ('ip', 'ruta')]]
        out = self.dibujo(self.doc(grafana_panel('table', 'Una', [('A', 'x')]), grafana_panel('table', 'Otra', [('A', 'y')])), {'x': cols, 'y': cols})
        self.assertEqual(out.count('class="bus"'), 1)

    # --- enlaces
    def enlace(self, url, **cols):
        tabla = grafana_panel('table', 'Contenedores', [('A', 'x')], (), {}, [('destino', {'links': [{'title': 'Ver los avisos', 'url': url}]})])
        otra = grafana_panel('table', 'Todos los avisos', [('A', 'y')])
        doc = self.doc(tabla, uid='infra-seguridad')
        otra['spec']['id'] = 20
        doc['spec']['elements']['avisos'] = otra
        doc['spec']['layout']['spec']['tabs'].append({'kind': 'TabsLayoutTab', 'spec': {'title': 'Detalle', 'layout': {
            'kind': 'GridLayout', 'spec': {'items': [{'kind': 'GridLayoutItem', 'spec': {'x': 0, 'y': 0, 'width': 1, 'height': 1,
             'element': {'kind': 'ElementReference', 'name': 'avisos'}}}]}}}})
        out = self.dibujo(doc, {'x': [[columna(k, 'string', [v]) for k, v in cols.items()] + [columna('Value #A', 'number', [1])]]})
        return re.search(r'class="abrir" href="([^"]*)"', out)

    def test_un_enlace_a_un_panel_del_pc_va_a_su_subpestana_del_movil(self):
        found = self.enlace('/d/infra-seguridad?viewPanel=20&var-equipo=${__data.fields.equipo}&var-objetivo=${__data.fields.objetivo:percentencode}'
                            '&var-correccion=.*&${__url_time_range}', destino='Reservas · app', equipo='ct-108', objetivo='mi app&otra')
        self.assertEqual(found[1], '/d/infra-movil-seguridad?kiosk&amp;dtab=Detalle&amp;var-equipo=ct-108&amp;'
                                   'var-objetivo=mi%20app%26otra&amp;var-correccion=.*')

    def test_un_valor_que_no_es_una_direccion_segura_no_se_enlaza(self):
        self.assertIsNone(self.enlace('${__value.raw}', destino='javascript:alert(1)'))
        self.assertEqual(self.enlace('${__value.raw}', destino='https://github.example/pr/1')[1], 'https://github.example/pr/1')

    def test_un_enlace_con_pestana_en_la_ruta_tampoco_sale_al_pc(self):
        found = self.enlace('/d/infra-servicios/estado?var-equipo=${__data.fields.equipo}&${__url_time_range}', destino='x', equipo='ct-1')
        self.assertEqual(found[1], '/d/infra-movil-servicios?kiosk&amp;var-equipo=ct-1')

    # --- filtros y periodo
    VARIABLES = (
        {'kind': 'QueryVariable', 'spec': {'name': 'equipo', 'label': 'Equipo', 'multi': True, 'includeAll': True, 'allValue': '.*',
         'current': {'text': 'All', 'value': '$__all'}, 'options': [],
         'query': {'spec': {'query': 'query_result(max by(equipo,maquina) (infra_pve_status))'}}}},
        {'kind': 'QueryVariable', 'spec': {'name': 'dominio', 'label': 'Dominio', 'includeAll': True, 'current': {'text': 'Todos', 'value': '$__all'},
         'options': [], 'query': {'spec': {'query': 'label_values(probe_success, web)'}}}},
        {'kind': 'CustomVariable', 'spec': {'name': 'pais', 'label': 'País', 'includeAll': True, 'current': {'text': 'Todos', 'value': '$__all'},
         'options': [], 'query': 'Alemania : DE,España : ES'}},
        {'kind': 'CustomVariable', 'spec': {'name': 'codigo', 'label': 'HTTP', 'current': {'text': 'Todos', 'value': '.*'}, 'query': 'Todos : .*, 404 : 404',
         'options': [{'text': 'Todos', 'value': '.*'}, {'text': 'Errores', 'value': '[45]..'}]}},
        {'kind': 'TextVariable', 'spec': {'name': 'buscar', 'label': 'Buscar', 'current': {'text': '', 'value': ''}}})

    def con_filtros(self, expr, url='', **D):
        doc = self.doc(grafana_panel('stat', 'Peticiones', [('A', expr)]), uid='infra-npm', variables=self.VARIABLES)
        return self.dibujo(doc, D=dict(self.FICHA, **D), url=url)

    def test_cada_vista_lleva_solo_los_filtros_que_usa(self):
        out = self.con_filtros('x{web="${dominio:raw}"}', dominio=[serie(1, web='reservas.example')], v_dominio=[serie(1, web='reservas.example')])
        self.assertEqual(re.findall(r'data-var="(\w+)"', out), ['dominio'])
        self.assertIn('<option value="$__all" selected>Todos</option>', out)
        self.assertIn('<option value="reservas.example">reservas.example</option>', out)
        self.assertNotIn('data-var', self.con_filtros('x'))

    def test_el_filtro_de_equipo_usa_los_nombres_sin_otra_consulta(self):
        out = self.con_filtros('x{equipo=~"$equipo"}', '?var-equipo=ct-108')
        self.assertIn('<option value="ct-108" selected>Reservas</option>', out)
        self.assertNotIn('v_equipo', out)

    def test_varios_equipos_elegidos_en_el_pc_se_respetan(self):
        out = self.con_filtros('x{equipo=~"$equipo"}', '?var-equipo=ct-108&var-equipo=ct-110')
        self.assertRegex(out, r'<option value="" selected[^>]*>Varios \(2\)</option>')

    def test_los_filtros_fijos_y_el_texto_libre(self):
        out = self.con_filtros('x{pais="$pais",c="$codigo"} |= `${buscar:raw}`', '?var-pais=ES&var-buscar=%3Cadmin%3E')
        self.assertIn('<option value="ES" selected>España</option>', out)
        self.assertIn('<option value="[45]..">Errores</option>', out)
        self.assertIn('value="&lt;admin&gt;"', out)
        self.assertRegex(out, r'data-quitar="pais"[^>]*><span>España</span>')           # lo que está puesto se ve y se quita de un toque
        self.assertRegex(out, r'data-quitar="buscar"[^>]*><span>&lt;admin&gt;</span>')

    def test_un_filtro_que_no_sabe_ofrecer_es_un_error(self):
        rara = {'kind': 'QueryVariable', 'spec': {'name': 'raro', 'current': {'text': '', 'value': ''}, 'query': {'spec': {'query': 'metrics(.*)'}}}}
        with self.assertRaisesRegex(ValueError, 'raro'):
            atalaya.movil(self.doc(grafana_panel('stat', 'X', [('A', 'x{a="$raro"}')]), variables=[rara]))

    def tiempos(self, *panels):
        panel = self.panel(self.doc(*panels))
        code = panel['vizConfig']['spec']['options']['afterRender']
        return panel['data']['spec']['queryOptions'], json.loads(re.search(r'PERIODO = ([^,;]+)', code)[1]), json.loads(re.search(r'FIJO = ("[^"]*")', code)[1])

    def test_el_periodo_se_elige_donde_cambia_algo(self):
        curva = lambda **t: ajusta(grafana_panel('timeseries', 'Curva', [('A', 'c')]), t, instant=False, range=True)
        cifra = lambda **t: ajusta(grafana_panel('stat', 'Cifra', [('A', 'x')]), t, instant=False, range=True)
        self.assertEqual(self.tiempos(curva(), cifra(timeFrom='24h'))[1], 'now-26h')
        self.assertEqual(self.tiempos(grafana_panel('stat', 'X', [('A', 'sum_over_time(x[$__range])')]))[1], 'now-26h')

    def test_si_los_paneles_fijan_su_periodo_se_respeta_y_se_dice(self):
        curva = ajusta(grafana_panel('timeseries', 'Curva', [('A', 'c')]), {'timeFrom': '14d', 'interval': '1h'}, instant=False, range=True)
        options, periodo, fijo = self.tiempos(curva)
        self.assertEqual((options['timeFrom'], options['interval'], options['maxDataPoints']), ('14d', '1h', 300))
        self.assertEqual((periodo, fijo), (None, 'últimos 14 días'))

    def test_si_nada_depende_del_periodo_no_se_ofrece(self):
        options, periodo, fijo = self.tiempos(grafana_panel('table', 'Ahora', [('A', 'x')]))
        self.assertEqual((periodo, fijo), (None, 'ahora'))
        self.assertNotIn('timeFrom', options)

    # --- detalles
    def test_las_explicaciones_del_pc_estan_al_final(self):
        out = self.dibujo(self.doc(ajusta(grafana_panel('stat', 'Basta actualizar', [('A', 'x')]), desc='Sin cambio de versión mayor.')))
        self.assertRegex(out, r'(?s)Qué significa cada dato.*<dt>Basta actualizar</dt><dd>Sin cambio de versión mayor.</dd>')

    def test_una_tabla_larga_prepara_el_detalle_al_abrirlo_y_busca_en_todo(self):
        tabla = grafana_panel('table', 'Peticiones', [('A', 'x')])
        cols = [columna(k, 'string', ['%s%d' % (k, i) for i in range(120)]) for k in ('ip', 'pais', 'ruta', 'agente')]
        page, *cuerpos = self.dibujo(self.doc(tabla), {'x': [cols]}).split('\n@@')
        self.assertEqual(page.count('data-fila'), 120)
        self.assertNotIn('<dt>agente</dt>', page)
        self.assertRegex(page, r'data-texto="[^"]*agente7[ "]')
        self.assertIn('<dt>agente</dt><dd>agente7</dd>', cuerpos[7])

    def test_con_miles_de_filas_solo_monta_las_que_se_ven_y_busca_en_todas(self):
        """Los avisos de Seguridad son más de 2.500: montarlos todos para enseñar doce atasca el teléfono."""
        estado = {'custom.cellOptions': {'type': 'pill'}, 'mappings': [{'type': 'value', 'options': {'x': {'text': 'x'}}}]}
        tabla = grafana_panel('table', 'Avisos', [('A', 'x')], (), {}, [('Prioridad', estado)])
        cols = [columna(k, 'string', ['%s<%d>' % (k, i) for i in range(500)]) for k in ('cve', 'paquete', 'nota')]
        cols.append(columna('Prioridad', 'string', ['Crítica' if i % 5 == 0 else 'Alta' for i in range(500)]))
        doc = self.doc(tabla)
        page = self.dibujo(doc, {'x': [cols]}).split('\n@@')[0]
        self.assertEqual(page.count('data-fila'), 12)
        self.assertIn('data-guardadas="0"', page)
        panel = self.panel(doc)
        code = panel['vizConfig']['spec']['options']['afterRender'].replace(atalaya.BOOT_MOVIL, '')
        ref = next(q['spec']['refId'] for q in panel['data']['spec']['queries'] if q['spec']['query']['spec']['expr'] == 'x')
        code += """
render(h.read([]), h, [{refId: %s, fields: %s}], false, '');
const n = (filtro, texto) => coinciden(guardadas[0], filtro, texto).length;
process.stdout.write(JSON.stringify([n('', ''), n('Crítica', ''), n('', 'paquete<77>'), n('Crítica', 'cve<77>'), n('', 'nada')]));""" % (json.dumps(ref), json.dumps(cols))
        out = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(out.stdout, '[500,100,1,0,0]', out.stderr[-600:])

    def test_mientras_llega_una_parte_no_dice_que_falten_datos(self):
        code = self.panel(self.doc(grafana_panel('table', 'Tabla', [('A', 'x')]), grafana_panel('stat', 'Cifra', [('A', 'y')])))
        code = code['vizConfig']['spec']['options']['afterRender'].replace('return montar(context, ', 'process.stdout.write(')
        for state, bien, mal in (('Loading', 'Cargando…', 'Sin datos'), ('Error', 'Una parte de los datos no se ha podido consultar', 'Cargando')):
            data = {'state': state, 'series': [{'refId': 'ficha', 'fields': [columna('Time', 'time', [1]), columna('Value', 'number', [1], equipo='ct-1')]}]}
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / 'panel.js'
                path.write_text('const context = {panelData: %s, grafana: {}};\n%s' % (json.dumps(data), code), encoding='utf-8')
                out = subprocess.run(['node', str(path)], capture_output=True, text=True, encoding='utf-8', check=True).stdout
            self.assertIn(bien, out)
            self.assertNotIn(mal, out)



def render_cabecera(after):
    code = after.split('\nconst failed')[0] + '\nprocess.stdout.write(render({}, h));'
    return subprocess.run(['node', '-e', code], capture_output=True, text=True, encoding='utf-8', check=True).stdout


if __name__ == '__main__':
    unittest.main()
