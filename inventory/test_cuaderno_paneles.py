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
from test_afectados import book, label, row
from test_grafana_estilo import Tabs

from bot import afectados

NOW = int(time.time())
COBERTURA = dict(hora=NOW, total=[8848, 2464], reglas=[2514, 1200], ia=[9, 9], sin_determinar=[29, 20], sin_investigar=[6296, 1300], falta=[['Está documentado, pero falta <i>', 29]],
                 gravedades=[['alta', 1200, NOW - 90000], ['desconocida', 7, NOW]], grupos=[339, 13, 326], velocidad=41.5, fin=0, sin_fecha='Hacen falta 7 días de datos.',
                 dias=[['2026-12-22', 6400, 0, 0, 0], ['2026-12-23', 6296, 12, 116, 90]])
CASO = dict(que='zlib sin corrección <b>', equipo='archivos', clase='cve', estado='Sin solución segura', espera='Que se publique zlib 2', siguiente='Volver a mirar',
            desde=NOW - 90000, inicio=NOW - 900, fin=NOW - 600, urgencia=9, veces=2, por='14 fallos', causa='No hay versión nueva', nivel='documentado', justifica='Lo dice Debian.', cita='<b>musl</b> only',
            fuentes=[['Debian', 'https://security-tracker.debian.org/tracker/CVE-2026-0001', NOW - 700, True, 'only affects musl <script>'], ['Un foro', 'javascript:alert(2)', NOW - 700, False, '']],
            leidas=5, aplica=[['CVE-2026-0001', 'no afecta', 'verificado', 'Solo con musl', 'archivos / web', 'libc=musl: hay glibc']], confirmar='Falta el 112',
            verificar='Repetir el análisis', volver='El snapshot', quedan=3, falto='Una consulta que no existe. Ver la configuración', antes=[[NOW - 99999, 'confirmada', 'esperar', 'Lo de antes']],
            decision='Ninguna vía es segura', accion='esperar', pruebas=['paquetes'], vias=[['Quitarlo', 'no sirve', 'Lo usa un servicio']], fallos=14, consultas=6,
            url='javascript:alert(1)', historia=[[NOW - 900, 'investigando', '']], cerrada=False)
CAMBIO = dict(hora=NOW - 500, equipo='tienda', que='Parches de Debian', quien='noche', quitados=0, criticos=0, dura=60, motivo='', resultado='hecho', texto='',
              versiones=['zlib 1 → 2'], comprobado='no', faltan=['CVE-2026-0001 en web'])
SABER = dict(estado='Solución verificada', problema='Compiladores que sobran', causa='Una instalación', confianza='verificado', fuentes=[['Debian', 'https://www.debian.org/x']], accion='quitar', objetivo='gcc',
             solucion='Quitarlos', resultado='14 menos', hora=NOW, verificada=NOW, usos=2, intentos=1, vale=['sistema: Debian 12'])
DIAS = [['2026-12-%02d' % n, n, n % 3, n % 2] for n in range(1, 15)]
HOJAS = {
    'hoy': dict(activas=0, abiertas=71, completadas=5, resueltos=2, eliminadas=165, verificar=1, bloqueados=3, aprobacion=4, reversiones=1, sola=3, pistas=1, persona=0, incorrecta=0, incompleta=2, error=1, sin_contrastar=9, contrastadas=4, no_afectan=2, dias=DIAS, guardian='',
                revision=0, repaso={}, investiga=True, actua=False),
    'investigaciones': dict(filas=[CASO], abiertas=71, total=80, en_curso=0, completadas=5, resueltas=2, sola=3, pistas=1, persona=0, incorrecta=0, incompleta=2, error=1, sin_contrastar=9, contrastadas=4, no_afectan=2, bloqueados=3, activa=True, actua=False),
    'reparacion': dict(filas=[CAMBIO], dias=DIAS, eliminadas=165, criticas=20, altas=60, solas=140, reaparecidas=1, revertidas=1, bien=30, mal=2, tiempo=7200, verificar=1,
                       sin_analizar=0, mitigadas=0, sin_correccion=300, vueltas=[dict(hora=NOW, que='CVE-2026-0002 en web', paquete='zlib')]),
    'aprendizaje': dict(filas=[SABER], total=1, verificadas=1, reutilizadas=1, recurrentes=1, sin_solucion=1, invalidadas=0, revisar=0, hipotesis=0, huecos=[['Una prueba de funcionamiento', 2, ['zlib <i>']]],
                        propuestas=[dict(sitio='docs.example.org', informacion='Opciones', insuficiente='No están', mantiene='Ejemplo', beneficio='Saberlo', validar='Su certificado', casos=['zlib'])],
                        lecciones=[dict(fecha='2026-12-23', que='Un servicio no arranca en la prueba', faltaba='Contexto', mejora='Se compara con lo de antes', prueba='test_x', estado='cerrada')])}


def fallos_de_prueba():
    """La hoja «aplicables», con dos equipos y de todo."""
    web = [row(aplica=label(), fixed='2'), row('CVE-2026-2', aplica=label('no afecta')), row('CVE-2026-3', aplica=label(level='contradictorio'))]
    more = [row(f'CVE-2025-{n}', part='db', package=f'pg{n}', imagen='example/db:2') for n in range(200)]
    return afectados.sheet({102: book(*web), 108: book(*more)}, {102: 'tienda', 108: 'blog'}.get, {102: 'mitienda'}, {'CVE-2026-1'})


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

    def test_what_has_been_looked_at_is_the_same_on_both_and_absent_without_data(self):
        for movil in (False, True):
            out = self.dibuja('investigaciones', movil=movil, cobertura=COBERTURA)
            for text in ('8.848', '2.464 CVE únicas', '6.296', '13 de 339', 'Sin fecha', 'Hacen falta 7 días', 'Entran 12, salen 116 y quedan 6.296', 'Altos: 1.200'):
                self.assertIn(text, out)
            self.assertNotIn('falta <i>', out)
            self.assertNotIn('Cuánto se ha investigado', self.dibuja('investigaciones', movil=movil, cobertura={}))

    def test_the_weight_of_atalaya_is_in_repairs_and_not_in_today(self):
        impacto = dict(ahora=dict(disco=52.4, memoria=0, procesador=3, hora=NOW, peor=['tienda', 'disco', 61.]), clones=1, ensayos=4, ensayo=660, investigacion=1500, aplazados=3, frenados=1, parados=1,
                       observados=0, medidos=40, ia=dict(queda=70, como='estimación', vuelve=0, no_antes=0, turnos=9, esperan=''),
                       incidentes=[dict(hora=NOW, equipo='archivos', que='Prueba en <un> clon', vecinos='tienda, liga', pico=dict(disco=88., memoria=1.), hizo='parado', servicios=[])])
        for movil in (False, True):
            out = self.dibuja('reparacion', movil=movil, impacto=impacto)
            for text in ('Impacto de Atalaya en el nodo', '52 %', 'Clones activos', 'Queda un 70 % (estimación)', 'tienda, liga esperaba por el disco', '88 %', 'Se paró la prueba'):
                self.assertIn(text, out)
            self.assertNotIn('<un>', out)
            self.assertIn('Impacto de Atalaya 1.0.0 en el nodo', self.dibuja('reparacion', movil=movil, impacto=dict(impacto, version='1.0.0')))
            self.assertIn('Nadie lo ha notado en 40 trabajos', self.dibuja('reparacion', movil=movil, impacto=dict(impacto, incidentes=[])))
            self.assertIn('Sin medir', self.dibuja('reparacion', movil=movil, impacto=dict(impacto, ahora={}, incidentes=[], medidos=0)))
            self.assertNotIn('Impacto', self.dibuja('reparacion', movil=movil))         # una hoja de antes de esto
            self.assertNotIn('Impacto', self.dibuja('hoy', movil=movil))

    def test_code_ahead_in_github_is_shown_with_its_reason(self):
        ahead = [dict(app='tienda', equipo='web', codigo='aaa1111', hasta='bbb2222', pull=7, cuando=NOW, porque='No <arranca>', cortada=False)]
        for movil in (False, True):
            out = self.dibuja('reparacion', movil=movil, distintos=ahead)
            for text in ('GitHub va por delante', 'tienda', 'propuesta 7', 'aaa1111', 'No se vuelve a desplegar sola'):
                self.assertIn(text, out)
            self.assertNotIn('<arranca>', out)
            self.assertNotIn('GitHub va por delante', self.dibuja('reparacion', movil=movil, distintos=[]))
            self.assertNotIn('GitHub va por delante', self.dibuja('reparacion', movil=movil))

    def test_each_way_of_reaching_the_solution_is_told_apart(self):
        for movil in (False, True):
            out = self.dibuja('investigaciones', movil=movil)
            for text in ('Correctas con pistas del historial', 'Correctas con tu ayuda', 'Sin contrastar todavía', 'Error del proveedor'):
                self.assertIn(text, out)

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
            for dicho in ('Por qué lo investiga', 'Causa, según la investigación', 'Documentado', 'Lo dice Debian.', 'CVE-2026-0001: no afecta', 'hay glibc', 'only affects musl', 'Lo que falta por confirmar', 'Falta el 112',
                          '3 CVE de este caso por mirar', 'Qué le ha faltado', 'Conclusiones anteriores', 'y 3 más', 'Cómo se vuelve atrás', 'Alternativas comprobadas', 'Lo usa un servicio', 'Qué espera', 'Qué ha decidido', 'Siguiente paso', 'Cronología'):
                self.assertIn(dicho, out)
            self.assertIn('solo observa', out)

    def test_what_comes_from_outside_is_text_and_never_code(self):
        for movil in (False, True):
            out = self.dibuja('investigaciones', movil=movil)
            self.assertIn('zlib sin corrección &lt;b&gt;', out)
            self.assertNotIn('javascript:', out)
            self.assertNotIn('<script>', out)
            self.assertIn('href="https://security-tracker.debian.org/tracker/CVE-2026-0001"', out)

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

    def test_few_cases_are_counted_and_many_are_a_percentage(self):
        for movil in (False, True):
            for parte in ('hoy', 'investigaciones'):
                self.assertIn('3 de 4', self.dibuja(parte, movil=movil))
                self.assertIn('25 %', self.dibuja(parte, movil=movil, sola=5, contrastadas=20))
                self.assertIn('Ninguna contrastada', self.dibuja(parte, movil=movil, sola=0, contrastadas=0))

    def test_it_says_what_is_missing_and_what_a_person_had_to_fix(self):
        for movil in (False, True):
            out = self.dibuja('aprendizaje', movil=movil)
            for dicho in ('Una prueba de funcionamiento', 'zlib &lt;i&gt;', 'docs.example.org', 'espera tu autorización', 'Un servicio no arranca en la prueba', 'test_x'):
                self.assertIn(dicho, out)
            self.assertIn('Ninguna intervención apuntada', self.dibuja('aprendizaje', movil=movil, lecciones=[], huecos=[], propuestas=[]))

    def test_the_other_dashboards_do_not_carry_it(self):
        self.assertNotIn('cuaderno', re.sub(r"\n.*cuadernoMovil\(b, D\).*\n", '\n', atalaya.ui('nativo.js')))
        self.assertNotIn('.cuad', atalaya.estilos() + atalaya.estilos(movil=True))


class Aplicables(Paneles):
    """Seguridad › Nos afecta."""
    @classmethod
    def setUpClass(cls):
        Tabs.setUpClass()
        cls.antes = Tabs.new['infra-seguridad']
        cls.pc = atalaya.panorama(json.loads(json.dumps(cls.antes)), 'infra-seguridad')
        cls.movil = atalaya.movil(json.loads(json.dumps(cls.pc)))

    def dibuja(self, hojas, movil=False, filtro=None):
        lineas = [json.dumps(dict(x, tipo='aplicables', hora=NOW), ensure_ascii=False) for x in hojas]
        frame = lambda ref: dict(refId=ref, fields=[columna('Time', 'time', list(range(len(lineas)))), columna('Line', 'string', lineas[::-1])])
        lee = 'const x = JSON.parse(require("fs").readFileSync(0)), D = h.read(x);\n'
        if not movil:
            code = self.pc['spec']['elements']['atalaya-aplicables']['spec']['vizConfig']['spec']['options']['afterRender'].replace(atalaya.BOOT_APLICABLES, '')
            return self.corre(code + lee + f"const v = leerHoja(D, 'aplicables'); process.stdout.write(render(D) + (v ? cuerpoAplicables(v, gruposAplicables(v), {json.dumps(filtro or {})}) : ''));", [frame(atalaya.HOJA)])
        panel = self.movil['spec']['elements'][self.tabs(self.movil)['Nos afecta'][0]['spec']['element']['name']]['spec']
        asked = next(q['spec'] for q in panel['data']['spec']['queries'] if 'tipo="aplicables"' in json.dumps(q, ensure_ascii=False).replace('\\"', '"'))
        self.assertGreater(asked['query']['spec']['maxLines'], 5)
        ficha = [dict(refId='ficha', fields=[columna('Time', 'time', [1]), columna('Value', 'number', [1], **HOSTS[0]['l'])])]
        code = panel['vizConfig']['spec']['options']['afterRender'].replace(atalaya.BOOT_MOVIL, '')
        return self.corre(code + lee + 'process.stdout.write(render(D, h, x, false, "") + cuerpos.map(c => c()).join(""));', [frame(asked['refId'])] + ficha)

    def test_it_is_a_tab_of_its_own_and_the_rest_stays_as_it_was(self):
        self.assertEqual(list(self.tabs(self.pc))[:2], ['Panorama', 'Nos afecta'])
        self.assertEqual(list(self.tabs(self.movil)), list(self.tabs(self.pc)))
        for title, items in self.tabs(self.antes).items():
            self.assertEqual(self.tabs(self.pc)[title], items)

    def test_the_figures_the_evidence_and_the_places(self):
        for movil in (False, True):
            for lineas in (afectados.pieces(fallos_de_prueba()), afectados.pieces(fallos_de_prueba(), 4000)):
                out = self.dibuja(lineas, movil=movil)
                for dicho in ('203', '201', 'Por determinar', 'Se contradicen', 'only affects musl', 'hay glibc', 'proyecto mitienda', 'example/web:1', 'CVE-2026-1', 'se está explotando'):
                    self.assertIn(dicho, out)
                self.assertNotIn('Falta una parte', out)

    def test_lines_stay_small_however_much_evidence_there_is_and_each_flaw_keeps_its_own(self):
        rows = [row(f'CVE-2025-{n}', part='db', package=f'pg{n}', aplica=dict(label('no afecta'), motivo=f'motivo del fallo {n}. ' + 'x' * 200)) for n in range(60)]
        hoja = afectados.sheet({108: book(*rows)}, {108: 'blog'}.get, {})
        lineas = afectados.pieces(hoja, 6000)
        self.assertEqual([len(json.dumps(x, ensure_ascii=False).encode()) <= 7000 for x in lineas], [True] * len(lineas))
        cuyo = 'for (const g of v.grupos) if (!v.pruebas[g[7]][2].startsWith(`motivo del fallo ${g[8][0].split("-")[1]}.`)) throw new Error("prueba ajena " + g[8][0]);'
        js = Path(__file__).resolve().parent.parent / 'atalaya-ui' / 'cuaderno.js'
        reader = re.search(r'^function leerHoja.*?^}', js.read_text(encoding='utf-8'), re.M | re.S).group(0)
        code = ("const HOJA = 'h'; const lineas = JSON.parse(require('fs').readFileSync(0));\n" + reader +
                "\nconst v = leerHoja({h: [{lines: lineas}]}, 'aplicables'); if (v.grupos.length !== 60 || v.falta) throw new Error('faltan');\n" + cuyo)
        mandadas = [json.dumps(dict(x, tipo='aplicables', hora=NOW), ensure_ascii=False) for x in lineas]
        ran = subprocess.run(['node', '-e', code], input=json.dumps(mandadas), capture_output=True, text=True, encoding='utf-8')
        self.assertEqual((ran.returncode, ran.stderr), (0, ''))

    def test_a_missing_part_is_told(self):
        lineas = afectados.pieces(fallos_de_prueba(), 4000)
        for movil in (False, True):
            self.assertIn('Falta una parte', self.dibuja(lineas[:-1], movil=movil))
            self.assertNotIn('only affects musl', self.dibuja(lineas[1:], movil=movil))

    def test_everything_asked_can_be_filtered_and_the_figures_follow(self):
        lineas = afectados.pieces(fallos_de_prueba())
        cifra = lambda out: re.findall(r'<b>([\d.]+)</b>|class="v[^"]*">([\d.]+)', out)
        for filtro, dentro, fuera in ((dict(equipo='tienda'), 'zlib', 'pg7<'), (dict(componente='db'), 'pg7', 'CVE-2026-1<'), (dict(imagen='example/web:1'), 'zlib', 'pg7<'), (dict(proyecto='mitienda'), 'zlib', 'pg7<'),
                                      (dict(paquete='pg7'), 'pg7', 'CVE-2025-8<'), (dict(texto='cve-2025-7'), 'CVE-2025-7', 'CVE-2025-8<'), (dict(estado='No nos afecta'), 'CVE-2026-2', 'CVE-2026-1<')):
            with self.subTest(filtro=filtro):
                out = self.dibuja(lineas, filtro=filtro).split('fallo a fallo')[-1]
                self.assertIn(dentro, out)
                self.assertNotIn(fuera, re.sub(r'<select.*?</select>', '', out, flags=re.S))
                self.assertIn('Quitar filtros', out)
        self.assertIn('Se muestran 120 grupos de 203', self.dibuja(lineas))
        self.assertIn('Nada coincide', self.dibuja(lineas, filtro=dict(texto='no existe')))


for name in [n for n in dir(Paneles) if n.startswith('test_') and n not in vars(Aplicables)]:
    setattr(Aplicables, name, None)         # las de la clase de arriba son del otro panel


if __name__ == '__main__':
    unittest.main()
