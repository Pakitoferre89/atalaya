"""Una prueba (o varias) por cada fallo corregido en la fase 1. Todas se vieron fallar antes.

Se ejecuta el código real contra el Proxmox simulado de simulador.py.
"""
import contextlib
import datetime
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ['ATALAYA_CONFIG'] = str(Path(__file__).with_name('config-pruebas.json'))
root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root / 'inventory')]
import simulador
from simulador import ME, Casa, Corte, Equipo, contenedor


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


app = load('aprobaciones', root / 'aprobaciones.py')
central = load('central', root / 'inventory/analisis-central.py')
box = load('sandbox', root / 'sandbox.py')

AFTERNOON = int(datetime.datetime(2026, 12, 22, 16, 0).timestamp())
FOUR = int(datetime.datetime(2026, 12, 23, 4, 0).timestamp())
DAY = 86400


class Escenario(unittest.TestCase):
    """Una casa pequeña: AdGuard, una tienda con MySQL, un CT normal, otro ajeno y Monitoring."""
    automatic = True

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.house = Casa(AFTERNOON)
        self.house.cts = {
            100: Equipo('adguard', version='0.107.1', ports={'22', '53'}),
            102: Equipo('Tienda', servers=[['tienda-db-1', 'mysqld']], ports={'22', '3000'}, containers={
                'tienda-app-1': contenedor('sha256:app'), 'tienda-db-1': contenedor('sha256:vieja')}),
            110: Equipo('Monitoring', key=False, ports={'22', '443'}, containers={
                'grafana-1': contenedor('sha256:grafana')}),
            112: Equipo('archivos', ports={'22', '445'}, containers={'web-1': contenedor('sha256:web')}),
            150: Equipo('ajeno', key=False)}
        self.house.registry = {'mysql:8': 'sha256:vieja'}
        self.house.published = {'adguard': '0.107.1'}
        settings = dict(no_parchear=[], parchear_monitoring=False,
                        sandbox=dict(activo=True, automatico=self.automatic))
        stack = self.house.replace(central, app, box)
        for module in (central, app):
            stack.enter_context(mock.patch.dict(module.CFG, settings))
        stack.enter_context(mock.patch.object(central, 'NEVER_PATCH', set()))
        stack.enter_context(mock.patch.object(central, 'COPIES', str(self.folder / 'copias')))
        stack.enter_context(mock.patch.object(central, 'STATE', str(self.folder / 'cve/estado.json')))
        stack.enter_context(mock.patch.object(central, 'analyze', lambda node, ct: None))
        stack.enter_context(mock.patch.dict(app.DEPLOY['tienda'], url='http://localhost:3000/'))
        stack.enter_context(mock.patch.dict(os.environ, ATALAYA_DATOS=str(self.folder / 'datos')))
        self.noise = io.StringIO()
        stack.enter_context(contextlib.redirect_stdout(self.noise))
        stack.enter_context(contextlib.redirect_stderr(self.noise))
        self.addCleanup(stack.close)
        self.start()

    stay = ()                   # los fallos que siguen en lo que se construye en el clon; None: no se puede saber

    # --- el bot, como lo arranca serve() ---------------------------------------
    def start(self):
        """Arranca (o reinicia) el bot: solo conserva lo que esté en disco."""
        path = self.folder / 'estado.json'
        state = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
        node = central.Node()
        self.bot = app.Service(
            central, node, self.house.post, ME, state, latest=self.latest,
            lock=contextlib.nullcontext, sleep=self.house.sleep, quiet=lambda: True, clock=self.house.time,
            box=box.Sandbox(node, central.worse, sleep=self.house.sleep, clock=self.house.time),
            hub=self.house.hub if self.house.github else None,
            save=lambda: path.write_text(json.dumps(state), encoding='utf-8'))
        self.state = state
        self.bot.examine = simulador.comprobado(self.bot, lambda: self.stay)

    def latest(self, name):
        if name not in self.house.published:
            raise OSError('GitHub no contesta')
        return self.house.published[name]

    def turn(self):
        self.bot.turn(self.house.now)

    def look(self):
        """Busca novedades ahora, como hace cada seis horas."""
        self.state['scanned'] = 0
        self.turn()

    def bot_until(self, when):
        while self.house.now < when:
            self.turn()
            self.house.now += 60

    def patches(self, when=None):
        """Los parches de las 04:00."""
        self.house.now = when or FOUR
        central.night(central.Node())

    def night(self, start=FOUR):
        self.patches(start)
        self.house.now = max(self.house.now, start + 30 * 60)
        self.bot_until(start + 3 * 3600 + 600)

    # --- lo que se mira -----------------------------------------------------------
    def text(self):
        return '\n'.join(self.house.texts())

    def changes(self, ct, since=0):
        return [what for when, who, what in self.house.touched if who == ct and when >= since]


class Nº1ClonAjeno(Escenario):
    def test_when_the_clone_fails_the_ct_that_has_that_number_is_not_touched(self):
        self.house.next_id = 150                     # otro lo ha cogido entre medias
        result = self.bot.box.probe(112, dict(online=['docker compose pull']))
        self.assertFalse(result['ok'])
        self.assertTrue(self.house.cts[150].running)
        self.assertEqual(self.changes(150), [])

    def test_a_clone_left_by_a_cut_is_removed_with_the_text_proxmox_really_returns(self):
        clone = Equipo('sandbox-112', running=False)
        clone.conf['description'] = box.MARK + '%0A'
        self.house.cts[180] = clone
        self.assertEqual(self.bot.box.sweep(), [180])


class Nº2RevisarAMano(Escenario):
    def leave_broken(self):
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.house.bad[('openssl', '2')] = 'servicio'
        self.house.broken_rollback = {112}
        self.patches()
        self.assertIn('REVISAR A MANO', (central.Node().patch_status(112) or {})['estado'])
        self.house.cts[112].inside['pending'] = [('curl', '1', '2')]

    def test_the_next_night_does_not_patch_it_again(self):
        self.leave_broken()
        self.start()                                 # y aunque se reinicie Atalaya
        self.patches(FOUR + DAY)
        self.assertEqual(self.changes(112, FOUR + DAY), [])

    def test_the_patch_engine_sees_what_the_bot_marked(self):
        self.house.registry['mysql:8'] = 'sha256:mala'
        self.house.bad['sha256:mala'] = 'muere'
        self.house.bad['sha256:vieja'] = 'muere'     # y al volver tampoco arranca
        self.bot.refresh('tienda', self.house.now, 'mysql:8')
        self.assertIn('REVISAR A MANO', self.text())
        self.house.cts[102].inside['pending'] = [('curl', '1', '2')]
        self.patches()
        self.assertEqual(self.changes(102, FOUR), [])


class Nº3AvisoAntes(Escenario):
    def new_image(self):
        self.house.registry['mysql:8'] = 'sha256:nueva'

    def test_without_a_delivered_notice_nothing_is_applied(self):
        self.new_image()
        self.house.silent = lambda now: now < FOUR   # Telegram caído toda la tarde
        with contextlib.suppress(OSError):
            self.look()
        self.house.now = FOUR + 1860
        before = len(self.house.texts())
        self.bot.run_due(self.house.now)
        self.assertEqual(before, 0)
        self.assertEqual(self.changes(102, FOUR), [])

    def test_a_cancel_that_was_waiting_is_read_before_applying(self):
        self.new_image()
        self.look()
        self.house.press('No aplicar', 'mysql:8')
        self.house.now = FOUR + 1860
        self.bot.run_due(self.house.now)             # la vuelta que coincide con las 04:30
        self.assertEqual(self.changes(102, FOUR), [])

    def test_without_telegram_at_that_time_it_waits(self):
        self.new_image()
        self.look()
        self.house.silent = lambda now: True
        self.house.now = FOUR + 1860
        with contextlib.suppress(OSError):
            self.bot.run_due(self.house.now)
        self.assertEqual(self.changes(102, FOUR), [])


class Nº4MismaVersion(Escenario):
    def test_a_fixed_version_of_a_failed_patch_is_installed(self):
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.house.bad[('openssl', '2')] = 'servicio'
        self.patches()
        self.assertIn('Deshecho', central.Node().patch_status(112)['estado'])
        self.patches(FOUR + DAY)                     # la misma no se reintenta
        self.assertEqual(self.changes(112, FOUR + DAY), [])
        self.house.cts[112].inside['pending'] = [('openssl', '1', '3')]
        self.patches(FOUR + 2 * DAY)
        self.assertEqual(self.house.cts[112]['pending'], [])


class Nº6Salud(Escenario):
    def apply(self, how):
        self.house.registry['mysql:8'] = 'sha256:mala'
        self.house.bad['sha256:mala'] = how
        self.bot.refresh('tienda', self.house.now, 'mysql:8')
        return self.house.cts[102]['containers']['tienda-db-1']['image']

    def test_an_image_that_restarts_in_a_loop_goes_back(self):
        self.assertEqual(self.apply('bucle'), 'sha256:vieja')

    def test_an_image_that_breaks_the_web_goes_back(self):
        self.assertEqual(self.apply('web'), 'sha256:vieja')

    def test_patches_that_leave_a_container_in_a_loop_are_undone(self):
        for how in ('bucle', 'enfermo'):
            with self.subTest(how):
                self.house.cts[112].inside['pending'] = [('libc6', '1', how)]
                self.house.bad[('libc6', how)] = how
                self.patches(self.house.now + DAY)
                self.assertIn('Deshecho', central.Node().patch_status(112)['estado'])


class Nº7Corte(Escenario):
    def cut_at(self, word):
        self.house.trap = lambda argv: 'corte después' if word in ' '.join(argv) else None

    def back(self):
        self.house.trap = None
        self.house.reboot()
        self.start()
        self.turn()

    def test_a_cut_after_installing_ends_as_it_was(self):
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.house.bad[('openssl', '2')] = 'servicio'
        self.cut_at('apt-get install')
        with self.assertRaises(Corte):
            self.patches()
        self.back()
        self.assertEqual(self.house.cts[112]['failed'], set())
        self.assertIn('archivos', self.text())

    def test_a_cut_gives_back_the_borrowed_resources(self):
        self.house.published['adguard'] = '0.108.0'
        self.cut_at('AdGuardHome --update')
        with self.assertRaises(Corte):
            self.bot.update('adguard', self.house.now)
        self.assertEqual(self.house.cts[100].conf['cores'], '4')
        self.back()
        self.assertEqual(self.house.cts[100].conf['cores'], '2')

    def test_a_cut_deploy_is_not_undone_alone_but_stops_and_tells(self):
        self.house.registry['mysql:8'] = 'sha256:nueva'
        self.cut_at('compose up')
        with self.assertRaises(Corte):
            self.bot.refresh('tienda', self.house.now, 'mysql:8')
        self.back()
        self.assertNotIn('rollback', ' '.join(self.changes(102)))
        self.assertIn('Tienda', self.text())
        self.house.cts[102].inside['pending'] = [('curl', '1', '2')]
        self.patches()
        self.assertEqual(self.changes(102, FOUR), [])


class Nº8Monitoring(Escenario):
    def setUp(self):
        super().setUp()
        self.house.cts[110].inside['pending'] = [('openssl', '1', '2')]

    def test_its_pending_patches_are_told_with_a_button_that_works(self):
        self.look()
        self.house.press('Actualizar', 'Monitoring')
        self.turn()
        self.house.press('Confirmar', 'Monitoring')
        self.turn()
        self.assertEqual(self.house.cts[110]['pending'], [])
        self.assertIn('snapshot', ' '.join(self.changes(110)))

    def test_the_night_leaves_it_alone_unless_you_ask_for_it(self):
        self.patches()
        self.assertEqual(self.changes(110), [])
        with mock.patch.dict(central.CFG, parchear_monitoring=True):
            self.house.cts[112].inside['pending'] = [('curl', '1', '2')]
            self.patches(FOUR + DAY)
        self.assertEqual(self.house.cts[110]['pending'], [])
        order = [ct for _, ct, what in self.house.touched if what == 'parches']
        self.assertEqual(order[-1], 110)             # el último: es quien vigila a los demás


class Nº9Almacenamiento(Escenario):
    def test_a_pool_filling_up_is_told_once(self):
        self.house.storage['data2'][1] = 86.0
        self.look()
        self.look()
        self.assertEqual(sum('data2' in text for text in self.house.texts()), 1)

    def test_its_metadata_count_too(self):
        self.house.storage['data2'][2] = 88.0
        self.look()
        self.assertIn('data2', self.text())

    def test_almost_full_nothing_is_changed_not_even_with_the_button(self):
        self.house.storage['local-lvm'][1] = 93.0
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.patches()
        self.bot.execute(dict(kind='parches', target=112), self.house.now)
        self.assertEqual(self.changes(112), [])
        self.assertIn('No se ha tocado', self.text())


class Avisos(Escenario):
    """Lo que ha pasado se guarda antes de contarlo, y lo que no llega se repite."""

    def test_a_result_that_telegram_did_not_take_arrives_later(self):
        self.house.published['adguard'] = '0.108.0'
        self.house.silent = lambda now: True
        with contextlib.suppress(OSError):
            self.bot.update('adguard', self.house.now)
        self.house.silent = lambda now: False
        self.start()
        self.turn()
        self.assertIn('Actualizado de 0.107.1 a 0.108.0', self.text())

    def test_a_slow_start_after_going_back_is_not_a_false_alarm(self):
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.house.cts[112]['containers']['web-1'].update(slow=120)
        self.house.bad[('openssl', '2')] = 'servicio'
        self.patches()
        self.assertNotIn('REVISAR', central.Node().patch_status(112)['estado'])

    def test_a_clone_without_network_says_nothing_about_the_change(self):
        self.house.clone_net = False
        result = self.bot.box.probe(112, dict(online=['docker compose pull']))
        self.assertFalse(result['tested'])


if __name__ == '__main__':
    unittest.main()
