"""Cuatro casas: con todo, sin OPNsense, sin Cloudflare y sin nada. Lo que no se tiene no sale; lo que se tiene
y ha dejado de funcionar, sí."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_grafana_atalaya import HOSTS, MAPA, serie
from test_grafana_elite import elite, installed

atalaya = elite.atalaya
TODO = {'cloudflare': True, 'npm': True}
WAN = [serie(1, nombre='WAN')]
SOLA = [serie(1, nombre='Router', ip='192.0.2.1'), serie(1, nombre='Internet'), serie(1, nombre='DNS')]
SIN_VM = [s for s in MAPA['pve'] if s['l']['nombre'] != 'OPNsense']
NODO = [serie(1000, sentido='in')]


def setUpModule():
    if not shutil.which('node'):
        raise unittest.SkipTest('Dibuja con Node.js, y aquí no está.')


def render(name, data, casa=TODO, page='infra-inicio'):
    """El dibujo de un panel en una casa concreta."""
    with mock.patch.object(atalaya, 'CASA', casa):
        head = (f"const PAGE = '{page}', VISTA = 'Ahora', VISTAS = ['Ahora'], PERIODO = null, FIJO = '', FILTROS = [];\n"
                + atalaya.ui('base.js') + atalaya.ui('pulso.js'))
        if name == 'movil':
            head += atalaya.ui('tactil.js') + atalaya.ui('armazon.js')
        code = head + atalaya.ui(name + '.js')
    show = "armazon(D, render(D, h), null, false, '', '')" if name == 'movil' else 'render(D, h)'
    code += f'\nconst D = JSON.parse(require("fs").readFileSync(0)); process.stdout.write({show});'
    with tempfile.TemporaryDirectory() as folder:       # como argumento no cabe en Windows
        script = Path(folder) / 'panel.js'
        script.write_text(code, encoding='utf-8')
        done = subprocess.run(['node', str(script)], input=json.dumps(data), text=True, encoding='utf-8', capture_output=True)
    if done.returncode:
        raise AssertionError(done.stderr)
    return done.stdout


def text(html):
    return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', html))


class Dibujo(unittest.TestCase):
    def test_sin_cortafuegos_en_proxmox_el_mapa_ensena_el_router_y_su_ip(self):
        out = text(render('mapa', dict(MAPA, pve=SIN_VM, gw=SOLA, net=[serie(1000)], nodo=NODO)))
        self.assertIn('Router 192.0.2.1', out)
        self.assertIn('Internet · con conexión', out)
        self.assertIn('DNS · responde', out)
        self.assertNotRegex(out, 'Cortafuegos|kb/s|Router ·')      # el tráfico del nodo no es el de Internet

    def test_con_un_opnsense_fuera_de_proxmox_sigue_siendo_el_cortafuegos(self):
        self.assertIn('Cortafuegos puerta de enlace', text(render('mapa', dict(MAPA, pve=SIN_VM, gw=WAN))))

    def test_el_router_caido_sale_en_rojo_y_el_dns_no_corta_internet(self):
        caido = render('mapa', dict(MAPA, pve=SIN_VM, gw=[serie(0, nombre='Router', ip='192.0.2.1'),
                                                         serie(0, nombre='Internet'), serie(0, nombre='DNS')]))
        self.assertEqual(caido.count('class="core bad"'), 2)
        self.assertIn('wire cut', caido)
        dns = render('mapa', dict(MAPA, pve=SIN_VM, gw=SOLA[:2] + [serie(0, nombre='DNS')]))
        self.assertIn('wire live', dns)
        self.assertIn('DNS · no responde', dns)

    def test_el_trafico_dice_de_quien_es(self):
        self.assertIn('Tráfico del nodo', render('lateral', {'nodo': NODO, 'net': [serie(1000)]}))
        self.assertIn('Tráfico por el cortafuegos', render('lateral', {'net': [serie(1000)]}))

    def test_sin_webs_no_hay_tarjetas_de_webs(self):
        out = render('kpi', {'h_host': [serie(1)], 'h_gw': SOLA}, {'cloudflare': False, 'npm': False})
        self.assertNotRegex(text(out), '(?i)webs|disponibilidad')
        self.assertIn('4 de 4 comprobaciones', out)
        self.assertIn('Router contesta', out)
        self.assertIn('Conexión', out)

    def test_tenerlo_y_que_falle_no_es_no_tenerlo(self):
        out = render('kpi', {'h_host': [serie(1)], 'h_gw': [serie(0, nombre='WAN')]})
        self.assertIn('Servicios web', out)
        self.assertIn('Sin datos de webs', out)
        self.assertIn('WAN caída', out)

    def test_el_menu_solo_lleva_lo_que_hay(self):
        for casa, menu, ausente in (
                (TODO, ['Tráfico', 'Cloudflare'], ['Ataques']),
                ({'cloudflare': False, 'npm': True}, ['Tráfico', 'Ataques'], ['Cloudflare']),
                ({'cloudflare': True, 'npm': False}, ['Cloudflare'], ['Tráfico', 'Ataques']),
                ({'cloudflare': False, 'npm': False}, [], ['Tráfico', 'Cloudflare', 'Ataques'])):
            data = {'ficha': HOSTS, 'h_gw': SOLA, 'cf': [serie(12)]}
            for name in ('cabecera', 'movil'):
                with self.subTest(name, **casa):
                    out = text(render(name, data, casa))
                    if name == 'movil':
                        out = out.replace('Tráfico del nodo', '')
                    for word in menu:
                        self.assertIn(word, out)
                    for word in ausente:
                        self.assertNotIn(word, out)
                    for word in ('Resumen', 'Equipos', 'Proxmox', 'Seguridad', 'Agentes IA'):
                        self.assertIn(word, out)

    def test_el_movil_cuenta_intentos_y_dice_como_va_la_conexion(self):
        out = text(render('movil', {'ficha': HOSTS, 'h_gw': SOLA, 'cf': [serie(12)], 'nodo': NODO, 'net': [serie(1000)]},
                          {'cloudflare': False, 'npm': True}))
        self.assertIn('12 intentos en 24 h', out)
        self.assertIn('Internet funciona', out)
        self.assertIn('Router contesta · 192.0.2.1', out)
        self.assertIn('Tráfico del nodo', out)
        out = text(render('movil', {'ficha': HOSTS, 'h_gw': SOLA[:2] + [serie(0, nombre='DNS')]}))
        self.assertIn('DNS no responde', out)


class Paneles(unittest.TestCase):
    """La instalación entera en cada casa."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(atalaya.CASA.update, TODO)
        self.base = Path(temp.name)
        (self.base / 'dashboards').mkdir()
        (self.base / 'runtime/collector/keys').mkdir(parents=True)
        for uid, doc in installed().items():
            name = 'seguridad' if uid == 'infra-seguridad' else uid
            (self.base / f'dashboards/{name}.json').write_text(json.dumps(doc), encoding='utf-8')
        for patcher in (mock.patch.object(elite, 'BASE', self.base), mock.patch.object(elite, 'restart'),
                        mock.patch('builtins.print')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def con(self, cloudflare=False, npm=False):
        guard, key = self.base / 'runtime/collector/guard.json', self.base / 'runtime/collector/keys/npm.key'
        guard.write_text(json.dumps({'cf': {'zones': []}} if cloudflare else {}), encoding='utf-8')
        key.write_text('x') if npm else key.unlink(missing_ok=True)

    def pages(self):
        found = {}
        for path in (self.base / 'dashboards').glob('*.json'):
            doc = json.loads(path.read_text(encoding='utf-8'))
            found[(doc.get('metadata') or {}).get('name') or doc.get('uid')] = doc
        return found

    def titles(self, doc):
        return {e['spec']['title'] for e in doc['spec']['elements'].values()}

    def test_sin_cloudflare_ningun_panel_habla_de_el_ni_dice_que_se_bloquee(self):
        self.con(npm=True)
        elite.install()
        pages = self.pages()
        self.assertEqual(pages['infra-cloudflare']['spec']['title'], '07 · Ataques | Intentos vistos en Nginx')
        for uid in ('infra-cloudflare', 'infra-movil-cloudflare'):
            shown = json.dumps(pages[uid], ensure_ascii=False)
            shown = re.sub(r'\bCASA\.cloudflare \? [^;\n]{0,40}Cloudflare', '', shown)   # el código, no lo que se lee
            shown = re.sub(r"CASA\.cloudflare \? 'Bloqueos y ataques'|CASA\.cloudflare \? 'intentos'", '', shown)
            self.assertEqual(re.findall(r'.{30}Cloudflare.{30}', shown), [], uid)
            self.assertEqual(re.findall(r'.{30}[Bb]loqueos.{20}', shown), [], uid)
        titles = self.titles(pages['infra-cloudflare'])
        self.assertLessEqual({'Intentos', 'Respondidos por tus webs', 'Recogida de Nginx'}, titles)
        self.assertFalse([t for t in titles if 'pasa' in t.lower()])
        expr = json.dumps(pages['infra-cloudflare'], ensure_ascii=False)
        self.assertIn('ataques', expr)
        self.assertIn('nadie los bloquea', expr)

    def test_sin_nada_no_hay_pagina_de_ataques_ni_franja_de_webs(self):
        self.con()
        elite.install()
        pages = self.pages()
        self.assertNotIn('infra-cloudflare', pages)
        self.assertNotIn('infra-movil-cloudflare', pages)
        front = pages['infra-inicio']['spec']
        self.assertNotIn('atalaya-servicios', front['elements'])
        cells = {i['spec']['element']['name']: i['spec'] for i in front['layout']['spec']['tabs'][0]['spec']['layout']['spec']['items']}
        self.assertEqual(cells['atalaya-actividad']['y'], cells['atalaya-mapa']['y'] + cells['atalaya-mapa']['height'])

    def test_con_cloudflare_y_sin_nginx_no_se_ensena_lo_que_llega_a_las_webs(self):
        self.con(cloudflare=True)
        elite.install()
        page = self.pages()['infra-cloudflare']
        self.assertIn('Bloqueos', self.titles(page))
        self.assertNotIn('Visitas por Cloudflare', self.titles(page))

    def test_al_anadir_cloudflare_los_paneles_se_rehacen_solos_y_una_vez(self):
        self.con(npm=True)
        elite.install()
        with mock.patch.object(elite, 'install', wraps=elite.install) as again:
            elite.review()
            self.assertEqual(again.call_count, 0)
            self.con(cloudflare=True, npm=True)
            elite.review()
            elite.review()
            self.assertEqual(again.call_count, 1)
        self.assertEqual(self.pages()['infra-cloudflare']['spec']['title'], '07 · Cloudflare | Ataques bloqueados')

    def test_repasar_no_instala_lo_que_no_estaba(self):
        with mock.patch.object(elite, 'install') as again:
            elite.review()
        again.assert_not_called()

    def test_una_configuracion_ilegible_no_esconde_nada(self):
        (self.base / 'runtime/collector/guard.json').write_text('roto', encoding='utf-8')
        self.assertTrue(elite.house()['cloudflare'])


if __name__ == '__main__':
    unittest.main()
