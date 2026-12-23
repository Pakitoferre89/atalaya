"""El guardián con un nodo de mentira: Atalaya arranca o no según lo que diga su código."""
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guardian

HOUR = 3600


class Casa(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        base = Path(self.folder.name)
        self.root, self.shared, self.config = base / 'root', base / 'datos', base / 'config.json'
        self.now, self.internet, self.asked, self.tasks, self.started = 1_800_000_000.0, True, [], {}, 0.0
        self.active, self.busy, self.cut = True, False, None
        self.config.write_text('{"agentes_ct": "111"}', encoding='utf-8')
        self.shared.mkdir()
        (self.shared / 'estado.json').write_text('{"dato": 1}', encoding='utf-8')
        self.code('aprobaciones.py', 'uno')
        self.code('bot/parte.py', 'latido.json')
        self.code('propuesta.py', 'uno')

    def code(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def text(self, name):
        path = self.root / name
        return path.read_text(encoding='utf-8') if path.exists() else None

    def everything(self):
        return ' '.join(p.read_text(encoding='utf-8') for p in self.root.rglob('*.py'))

    def run_command(self, args, timeout=60, **options):
        self.asked.append(args)
        if self.cut and self.cut in args:
            raise KeyboardInterrupt
        if args[:2] == ['systemctl', 'show']:
            if args[2] == guardian.SERVICE:
                return 0, (f"ActiveState={'active' if self.active else 'activating'}\nSubState={'running' if self.active else 'auto-restart'}\n"
                           f'ActiveEnterTimestampMonotonic={int(self.started * 1e6)}')
            return 0, 'Result=' + self.tasks.get(args[2], 'success')
        if args[0] == 'systemctl':
            self.active = args[1] in ('start', 'restart') and 'NO-ARRANCA' not in self.everything()
            self.started = self.now - 1_700_000_000
        elif args[-1] == 'cerebro' and 'MAL-CEREBRO' in self.everything():
            return 1, 'lo urgente va primero: igual'
        elif args[1:2] == ['-c'] and 'NO-CARGA' in self.everything():
            return 1, 'Traceback\nImportError: falta una pieza'
        return 0, ''

    def guard(self):
        """Cada vez uno nuevo: en el nodo cada ronda es un programa distinto."""
        one = guardian.Guardian(self.root, self.shared.parent / 'guardian', self.shared, self.config, self.shared / 'claves.json', self.shared / 'cerrojo',
                                run=self.run_command, online=lambda: self.internet, clock=lambda: self.now)
        one.uptime = lambda: self.now - 1_700_000_000
        one.working = lambda: self.busy
        return one

    def change(self, name='aprobaciones.py', text='dos', origin='despliegue', reason='mejora'):
        self.guard().before(origin)
        self.code(name, text)
        self.guard().run(['systemctl', 'restart', guardian.SERVICE])
        self.guard().watch(origin, reason)

    def rounds(self, minutes=10, beating=True):
        for _ in range(minutes):
            self.now += 60
            if beating and self.active:
                (self.shared / 'latido.json').write_text(json.dumps(dict(hora=self.now)), encoding='utf-8')
            self.guard().round()

    def told(self):
        return json.loads((self.shared / 'guardian.json').read_text(encoding='utf-8'))

    def kinds(self):
        return [one['tipo'] for one in self.told()['avisos']]


class Vuelve(Casa):
    def test_a_version_that_does_not_start_is_replaced_in_minutes(self):
        self.change(text='NO-ARRANCA')
        self.assertFalse(self.active)
        self.rounds(5)
        self.assertTrue(self.active)
        self.assertEqual(self.text('aprobaciones.py'), 'uno')
        told = self.told()
        self.assertEqual((told['estado'], told['avisos'][-1]['tipo'], told['avisos'][-1]['cambio'], told['avisos'][-1]['ficheros']),
                         ('recuperado', 'recuperado', 'mejora', ['aprobaciones.py']))

    def test_one_bad_round_is_not_enough(self):
        self.change()
        self.active = False
        self.rounds(2)
        self.active = True
        self.rounds(3)
        self.assertEqual(self.text('aprobaciones.py'), 'dos')
        self.assertEqual(self.kinds(), [])

    def test_only_the_code_goes_back_never_the_data(self):
        self.change(text='NO-ARRANCA')
        (self.shared / 'estado.json').write_text('{"dato": 2}', encoding='utf-8')
        self.rounds(5)
        self.assertEqual((self.shared / 'estado.json').read_text(encoding='utf-8'), '{"dato": 2}')

    def test_pieces_that_came_with_the_bad_version_leave_and_foreign_files_stay(self):
        self.guard().before()
        self.code('bot/nueva.py', 'NO-ARRANCA')
        (self.root / 'fotos.tar.gz').write_text('mío', encoding='utf-8')
        self.active = False
        self.guard().watch('despliegue', 'pieza nueva')
        self.rounds(5)
        self.assertIsNone(self.text('bot/nueva.py'))
        self.assertTrue((self.root / 'fotos.tar.gz').exists())

    def test_hung_is_restarted_first_and_only_then_replaced(self):
        self.change()
        self.rounds(20, beating=False)
        self.assertEqual((self.kinds(), self.text('aprobaciones.py')), (['reinicio'], 'dos'))
        self.rounds(25, beating=False)
        self.assertEqual((self.kinds()[-1], self.text('aprobaciones.py')), ('recuperado', 'uno'))

    def test_a_long_change_is_not_a_hang(self):
        self.change()
        self.busy = True
        self.rounds(120, beating=False)
        self.assertEqual(self.kinds(), [])

    def test_an_old_version_without_heartbeat_is_not_taken_for_hung(self):
        self.code('bot/parte.py', 'sin latido')
        self.change()
        self.rounds(60, beating=False)
        self.assertEqual(self.kinds(), [])

    def test_a_task_that_would_fail_is_found_by_rehearsing_it(self):
        self.change('inventory/analisis-central.py', 'NO-CARGA')
        self.rounds(12)
        self.assertEqual(self.kinds(), [])
        self.rounds(8)
        self.assertIsNone(self.text('inventory/analisis-central.py'))
        self.assertIn('ImportError', self.told()['avisos'][-1]['motivo'])

    def test_a_brain_that_answers_badly_does_not_condemn_other_changes(self):
        self.code('cerebro/pensar.py', 'uno')
        self.change('cerebro/pensar.py', 'MAL-CEREBRO', origin='despliegue')       # sin jaula en este equipo, por ejemplo: hay repuesto
        self.rounds(30)
        self.assertEqual(self.text('cerebro/pensar.py'), 'MAL-CEREBRO')

    def test_a_self_correction_of_the_brain_that_answers_badly_goes_back(self):
        self.code('cerebro/pensar.py', 'uno')
        self.change('cerebro/pensar.py', 'MAL-CEREBRO', origin='autocorreccion')
        self.rounds(30)
        self.assertEqual(self.text('cerebro/pensar.py'), 'uno')

    def test_with_a_machine_half_changed_it_waits(self):
        self.change(text='NO-CARGA')
        self.busy = True
        self.rounds(40)
        self.assertEqual(self.text('aprobaciones.py'), 'NO-CARGA')
        self.busy = False
        self.rounds(1)
        self.assertEqual(self.text('aprobaciones.py'), 'uno')

    def test_if_the_previous_one_does_not_work_either_it_uses_the_trusted_one(self):
        self.change(text='dos')
        self.change(text='tres NO-ARRANCA')
        real = self.run_command
        self.addCleanup(setattr, self, 'run_command', real)

        def world(args, **options):         # algo ha cambiado fuera y la segunda ya tampoco arranca
            out = real(args, **options)
            if self.text('aprobaciones.py') == 'dos':
                self.active = False
            return out
        self.run_command = world
        self.rounds(12)
        self.assertEqual((self.text('aprobaciones.py'), self.active), ('uno', True))

    def test_nothing_left_to_go_back_to_is_said_once(self):
        self.change(text='NO-ARRANCA')
        real = self.run_command

        def world(args, **options):
            out = real(args, **options)
            self.active = False
            return out
        self.run_command = world
        self.rounds(90)
        self.assertEqual(self.kinds().count('sin_salida'), 1)
        self.assertEqual(self.told()['estado'], 'bloqueado')

    def test_a_power_cut_at_every_step_of_going_back(self):
        for step in ('stop', 'start', 'push'):
            with self.subTest(step=step):
                self.code('aprobaciones.py', 'uno')
                self.code('propuesta.py', 'uno')
                self.guard().before()
                self.code('aprobaciones.py', 'NO-ARRANCA ' + step)
                self.code('propuesta.py', 'dos')
                self.active = False
                self.guard().watch('despliegue', step)
                self.cut = step
                with self.assertRaises(KeyboardInterrupt):
                    self.rounds(5)
                self.cut = None
                self.rounds(3)
                self.assertEqual((self.text('aprobaciones.py'), self.text('propuesta.py'), self.active), ('uno', 'uno', True))

    def test_what_runs_in_the_agents_container_goes_back_too(self):
        self.guard().before()
        self.code('aprobaciones.py', 'NO-ARRANCA')
        self.code('propuesta.py', 'dos')
        self.active = False
        self.guard().watch('despliegue', '')
        self.rounds(5)
        self.assertIn(['pct', 'push', '111', str(self.root / 'propuesta.py'), '/opt/agente/propuesta.py'], self.asked)

    def test_a_setting_that_breaks_it_goes_back_but_yours_are_respected(self):
        for mine in (False, True):
            with self.subTest(mine=mine):
                self.config.write_text('{"a": 1}', encoding='utf-8')
                self.guard().before()
                self.config.write_text('{"a": 2}', encoding='utf-8')
                self.code('aprobaciones.py', 'NO-ARRANCA')
                self.active = False
                self.guard().watch('despliegue', '')
                self.rounds(1)
                one = self.guard()
                if mine:
                    self.config.write_text('{"a": 3}', encoding='utf-8')
                one.restore(one.state['anterior'], 'prueba')
                self.assertEqual(json.loads(self.config.read_text(encoding='utf-8')), {'a': 3 if mine else 1})
                self.code('aprobaciones.py', 'uno')


class Contarlo(Casa):
    def shout(self, acknowledged=False):
        self.change(text='NO-ARRANCA')
        self.rounds(5)
        (self.shared / 'claves.json').write_text('{"token": "1:x", "user": 7}', encoding='utf-8')
        if acknowledged:
            (self.shared / 'guardian-visto.json').write_text(json.dumps(dict(vistos=[self.told()['avisos'][-1]['id']])), encoding='utf-8')
        sent = []
        with mock.patch.object(guardian.urllib.request, 'urlopen', lambda url, data, timeout: sent.append(data) or io.BytesIO()):
            self.guard().shout()
            self.assertEqual(sent, [])          # diez minutos para que lo cuente Atalaya, con su tarjeta
            self.now += 700
            self.guard().shout()
            self.guard().shout()
        return sent

    def test_if_nobody_tells_it_the_guardian_does_once(self):
        self.assertEqual(len(self.shout()), 1)

    def test_if_atalaya_told_it_the_guardian_keeps_quiet(self):
        self.assertEqual(self.shout(acknowledged=True), [])

    def test_without_telegram_nothing_breaks(self):
        self.change(text='NO-ARRANCA')
        self.rounds(5)
        self.now += 700
        with mock.patch.object(guardian.urllib.request, 'urlopen', side_effect=OSError('sin red')):
            self.guard().shout()


class Vigila(Casa):
    def test_it_is_trusted_only_after_three_days(self):
        self.change()
        first, new = self.guard().state['confianza'], self.guard().state['vigilando'][-1]['id']
        self.rounds(16)
        self.assertEqual(self.told()['vigila']['etapa'], '15 minutos')
        for hours, stage in ((1, '1 hora'), (6, '6 horas'), (24, '24 horas')):
            self.now += hours * HOUR
            self.rounds(1)
            self.assertEqual((self.told()['vigila']['etapa'], self.told()['confianza']), (stage, first))
        self.now += 72 * HOUR
        self.rounds(1)
        self.assertEqual((self.told()['vigila'], self.told()['confianza']), (None, new))

    def test_no_internet_is_not_the_codes_fault(self):
        self.change()
        self.internet, self.tasks = False, {'analisis-cve.service': 'exit-code'}
        self.now += HOUR
        self.rounds(10)
        self.assertEqual(self.kinds(), [])
        self.internet = True
        self.now += 6 * HOUR
        self.rounds(4)
        self.assertEqual(self.kinds(), ['recuperado'])

    def test_a_task_that_already_failed_is_not_the_new_versions_fault(self):
        self.tasks = {'analisis-cve.service': 'exit-code'}
        self.change()
        self.now += 7 * HOUR
        self.rounds(10)
        self.assertEqual(self.kinds(), [])

    def test_a_self_correction_waits_until_the_last_change_is_proven(self):
        self.change()
        with self.assertRaises(SystemExit):
            self.guard().before('autocorreccion')

    def test_going_back_keeps_watching_the_one_before(self):
        self.change(text='dos', reason='primera')
        self.change(text='NO-ARRANCA', reason='segunda')
        self.rounds(5)
        self.assertEqual((self.text('aprobaciones.py'), self.told()['vigila']['motivo'], self.told()['avisos'][-1]['cambio']), ('dos', 'primera', 'segunda'))

    def test_while_it_is_being_installed_nothing_is_judged(self):
        self.change()
        self.guard().before()
        self.code('aprobaciones.py', 'a medio copiar')
        self.active = False
        self.rounds(20)
        self.assertEqual((self.kinds(), self.text('aprobaciones.py')), ([], 'a medio copiar'))

    def test_an_installation_that_never_ended_is_undone(self):
        self.guard().before()
        self.code('aprobaciones.py', 'NO-ARRANCA')
        self.active = False
        self.rounds(40)
        self.assertEqual((self.text('aprobaciones.py'), self.active, self.told()['avisos'][-1]['origen']), ('uno', True, 'a medias'))

    def test_an_installation_that_was_cancelled_leaves_nothing_to_watch(self):
        self.guard().before()
        self.guard().watch('despliegue', 'no salió')
        self.assertIsNone(self.told()['vigila'])
        self.assertNotIn('cambiando', self.guard().state)

    def test_versions_are_kept_a_week_and_the_needed_ones_for_ever(self):
        for text in ('dos', 'tres', 'cuatro'):
            self.change(text=text)
        trusted = self.guard().state['confianza']
        self.now += 6 * 86400
        self.rounds(1)
        self.assertEqual(self.told()['versiones'], 4)
        self.now += 2 * 86400
        for _ in range(6):
            self.rounds(1)
        self.now += 8 * 86400
        self.rounds(2)
        one = self.guard()
        self.assertIsNotNone(one.manifest(one.fingerprint()[1]))
        self.assertLess(self.told()['versiones'], 4)
        self.assertIn(one.state['confianza'], one.state['versiones'])
        self.assertNotEqual(one.state['confianza'], trusted)

    def test_a_damaged_copy_is_never_used(self):
        self.change(text='NO-ARRANCA')
        one = self.guard()
        (one.base / 'versiones' / one.state['anterior'] / 'aprobaciones.py').write_text('otra cosa', encoding='utf-8')
        self.rounds(6)
        self.assertEqual(self.text('aprobaciones.py'), 'NO-ARRANCA')
        self.assertEqual(self.kinds(), ['sin_salida'])

    def test_code_touched_by_hand_is_not_what_was_tested(self):
        self.change()
        self.code('aprobaciones.py', 'a mano')
        self.rounds(2)
        self.assertEqual((self.kinds(), self.text('aprobaciones.py')), (['aviso'], 'a mano'))

    def test_it_works_without_the_data_folder(self):
        self.change(text='NO-ARRANCA')
        for path in self.shared.iterdir():
            path.unlink()
        self.shared.rmdir()
        self.shared.write_text('ocupado por un fichero', encoding='utf-8')
        for _ in range(4):
            self.now += 60
            self.guard().round()
        self.assertEqual(self.text('aprobaciones.py'), 'uno')


class Aparte(unittest.TestCase):
    def test_it_uses_nothing_from_atalaya(self):
        names = {p.stem for p in Path(guardian.__file__).parent.glob('*.py')} | {'bot', 'inventory'}
        found = set(re.findall(r'^\s*(?:import|from) (\w+)', Path(guardian.__file__).read_text(encoding='utf-8'), re.M))
        self.assertEqual(found & names, set())

    def test_it_starts_on_its_own(self):
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / 'guardian.py'
            copy.write_bytes(Path(guardian.__file__).read_bytes())
            done = subprocess.run([sys.executable, '-I', '-c', f'import runpy; runpy.run_path({str(copy)!r})'], capture_output=True, text=True)
            self.assertEqual((done.returncode, done.stderr), (0, ''))


if __name__ == '__main__':
    unittest.main()
