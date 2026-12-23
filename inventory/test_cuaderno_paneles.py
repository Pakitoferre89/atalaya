"""El panel 08 con el cuaderno: siete pestañas y las mismas cifras en el PC y en el teléfono."""
import json
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from test_grafana_atalaya import HOSTS, atalaya, columna
from test_grafana_estilo import Tabs

NOW = int(time.time())
CASO = dict(que='zlib sin corrección <b>', equipo='archivos', clase='cve', estado='Sin solución segura', espera='Que se publique zlib 2', siguiente='Volver a mirar',
            desde=NOW - 90000, inicio=NOW - 900, fin=NOW - 600, urgencia=9, veces=2, por='14 fallos', causa='No hay versión nueva', confianza='probable',
            decision='Ninguna vía es segura', accion='esperar', pruebas=['paquetes'], vias=[['Quitarlo', 'no sirve', 'Lo usa un servicio']], fallos=14, consultas=6,
            url='javascript:alert(1)', historia=[[NOW - 900, 'investigando', '']], cerrada=False)
CAMBIO = dict(hora=NOW - 500, equipo='tienda', que='Parches de Debian', quien='noche', quitados=0, criticos=0, dura=60, motivo='', resultado='hecho', texto='',
              versiones=['zlib 1 → 2'], comprobado='no', faltan=['CVE-2026-0001 en web'])
SABER = dict(estado='Solución verificada', problema='Compiladores que sobran', causa='Una instalación', confianza='confirmada', accion='quitar', objetivo='gcc',
             solucion='Quitarlos', resultado='14 menos', hora=NOW, verificada=NOW, usos=2, intentos=1, vale=['sistema: Debian 12'])
DIAS = [['2026-12-%02d' % n, n, n % 3, n % 2] for n in range(1, 15)]
HOJAS = {
    'hoy': dict(activas=0, abiertas=71, completadas=5, resueltos=2, eliminadas=165, verificar=1, bloqueados=3, aprobacion=4, reversiones=1, dias=DIAS, guardian='',
                revision=0, repaso={}, investiga=True, actua=False),
    'investigaciones': dict(filas=[CASO], abiertas=71, total=80, en_curso=0, completadas=5, resueltas=2, bloqueados=3, activa=True, actua=False),
    'reparacion': dict(filas=[CAMBIO], dias=DIAS, eliminadas=165, criticas=20, altas=60, solas=140, reaparecidas=1, revertidas=1, bien=30, mal=2, tiempo=7200, verificar=1,
                       sin_analizar=0, mitigadas=0, sin_correccion=300, vueltas=[dict(hora=NOW, que='CVE-2026-0002 en web', paquete='zlib')]),
    'aprendizaje': dict(filas=[SABER], total=1, verificadas=1, reutilizadas=1, recurrentes=1, sin_solucion=1, invalidadas=0, revisar=0, hipotesis=0)}


def setUpModule():
    if not shutil.which('node'):
        raise unittest.SkipTest('Dibuja con Node.js, y aquí no está.')


class Paneles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Tabs.setUpClass()
        cls.antes = Tabs.new['infra-agentes']
        cls.pc = atalaya.panorama(json.loads(json.dumps(cls.antes)), 'infra-agentes')
        cls.movil = atalaya.movil(json.loads(json.dumps(cls.pc)))

    @staticmethod
    def tabs(doc):
        return {t['spec']['title']: t['spec']['layout']['spec']['items'] for t in doc['spec']['layout']['spec']['tabs']}

    def corre(self, code, datos):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / 'panel.js'
            script.write_text(code, encoding='utf-8')
            done = subprocess.run(['node', str(script)], input=json.dumps(datos), text=True, encoding='utf-8', capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr[-1200:])
        for malo in ('NaN', 'undefined', '[object', 'null<'):
            self.assertNotIn(malo, done.stdout)
        return done.stdout

    def dibuja(self, parte, hora=NOW, movil=False, **cambia):
        linea = json.dumps(dict(HOJAS[parte], tipo=parte, hora=hora, **cambia), ensure_ascii=False)
        frame = lambda ref: dict(refId=ref, fields=[columna('Time', 'time', [1]), columna('Line', 'string', [linea])])
        lee = 'const x = JSON.parse(require("fs").readFileSync(0)), D = h.read(x);\n'
        if not movil:
            code = self.pc['spec']['elements']['atalaya-' + parte]['spec']['vizConfig']['spec']['options']['afterRender'].replace(atalaya.BOOT_CUADERNO, '')
            return self.corre(code + lee + 'process.stdout.write(render(D));', [frame(atalaya.HOJA)])
        title = next(t for t, (sheet, _) in atalaya.CUADERNO.items() if sheet == parte)
        name = self.tabs(self.movil)[title][0]['spec']['element']['name']
        panel = self.movil['spec']['elements'][name]['spec']
        ref = next(q['spec']['refId'] for q in panel['data']['spec']['queries'] if f'tipo="{parte}"' in q['spec']['query']['spec']['expr'])
        ficha = [dict(refId='ficha', fields=[columna('Time', 'time', [1]), columna('Value', 'number', [1], **HOSTS[0]['l'])])]
        code = panel['vizConfig']['spec']['options']['afterRender'].replace(atalaya.BOOT_MOVIL, '')
        return self.corre(code + lee + 'process.stdout.write(render(D, h, x, false, ""));', [frame(ref)] + ficha)

    def test_a_review_with_nothing_decided_does_not_hide_what_is_being_studied(self):
        repaso = dict(hora=NOW, cambios=4, fallidos=0, eliminadas=0, investigadas=0, resueltas=0, sin_ejecutar=[], pendientes=[], total=0)
        for movil in (False, True):
            out = self.dibuja('hoy', movil=movil, repaso=repaso, revision=NOW)
            self.assertIn('71 problemas en estudio', out)
            self.assertNotIn('Nada pendiente', out)
            self.assertIn('Nada pendiente', self.dibuja('hoy', movil=movil, repaso=repaso, revision=NOW, abiertas=0))

    def test_a_list_that_is_cut_says_so(self):
        for movil in (False, True):
            self.assertIn('Se muestran 1 de 80', self.dibuja('investigaciones', movil=movil))
            self.assertNotIn('Se muestran', self.dibuja('investigaciones', movil=movil, total=1))

    def test_seven_tabs_and_nothing_that_was_there_is_lost(self):
        titles = ['Hoy', 'Investigaciones', 'Autorreparación', 'Aprendizaje', 'Proyectos', 'Propuestas', 'Dependencias']
        self.assertEqual(list(self.tabs(self.pc)), titles)
        self.assertEqual(list(self.tabs(self.movil)), titles)
        self.assertLessEqual(set(self.antes['spec']['elements']), set(self.pc['spec']['elements']))
        for title in ('Proyectos', 'Propuestas', 'Dependencias'):
            self.assertEqual(self.tabs(self.pc)[title], self.tabs(self.antes)[title])

    def test_nothing_overlaps_in_the_first_tab(self):
        cells = [i['spec'] for i in self.tabs(self.pc)['Hoy']]
        taken = [(x, y) for c in cells for x in range(c['x'], c['x'] + c['width']) for y in range(c['y'], c['y'] + c['height'])]
        self.assertEqual(len(taken), len(set(taken)))

    def test_every_sheet_is_drawn_on_the_pc_and_on_the_phone(self):
        for parte, dicho in (('hoy', '165'), ('investigaciones', 'Que se publique zlib 2'), ('reparacion', 'CVE-2026-0001 en web'), ('aprendizaje', 'Compiladores que sobran')):
            for movil in (False, True):
                with self.subTest(parte=parte, movil=movil):
                    self.assertIn(dicho, self.dibuja(parte, movil=movil))

    def test_each_investigation_tells_the_whole_story(self):
        for movil in (False, True):
            out = self.dibuja('investigaciones', movil=movil)
            for dicho in ('Por qué lo investiga', 'Causa probable, sin confirmar', 'Alternativas comprobadas', 'Lo usa un servicio', 'Qué espera', 'Qué ha decidido', 'Siguiente paso', 'Cronología'):
                self.assertIn(dicho, out)
            self.assertIn('solo observa', out)

    def test_what_comes_from_outside_is_text_and_never_code(self):
        for movil in (False, True):
            out = self.dibuja('investigaciones', movil=movil)
            self.assertIn('zlib sin corrección &lt;b&gt;', out)
            self.assertNotIn('javascript:', out)

    def test_old_data_never_looks_current(self):
        for movil in (False, True):
            self.assertNotIn('Datos de hace', self.dibuja('reparacion', movil=movil))
            self.assertIn('Datos de hace 9 h', self.dibuja('reparacion', hora=NOW - 9 * 3600, movil=movil))

    def test_a_change_whose_flaw_remains_is_not_shown_as_good(self):
        out = self.dibuja('reparacion')
        self.assertIn('El fallo sigue', out)
        self.assertNotIn('Aplicado y verificado', out)

    def test_an_empty_sheet_says_so(self):
        for movil in (False, True):
            self.assertIn('No hay nada que investigar', self.dibuja('investigaciones', movil=movil, filas=[], activa=False))
            self.assertIn('apagada', self.dibuja('investigaciones', movil=movil, filas=[], activa=False))

    def test_the_other_dashboards_do_not_carry_it(self):
        self.assertNotIn('cuaderno', re.sub(r"\n.*cuadernoMovil\(b, D\).*\n", '\n', atalaya.ui('nativo.js')))
        self.assertNotIn('.cuad', atalaya.estilos() + atalaya.estilos(movil=True))


if __name__ == '__main__':
    unittest.main()
