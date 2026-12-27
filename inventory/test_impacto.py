"""Vigilar lo que molesta Atalaya: mide a los vecinos, frena, para un clon y nunca corta un cambio de verdad."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root / 'inventory')]
import test_sandbox as t  # noqa: E402
import historial  # noqa: E402
import politicas  # noqa: E402
from bot import impacto  # noqa: E402

NOW = 1_800_000_000.
CALM = dict(disco=1., memoria=0., procesador=3.)
BUSY = dict(CALM, disco=85.)


class Casa(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for one in (mock.patch.dict(os.environ, ATALAYA_DATOS=self.tmp.name), mock.patch.object(impacto, 'EVERY', 0.001), mock.patch.object(impacto, '_braked', set())):
            one.start()
            self.addCleanup(one.stop)
        self.now, self.asked = NOW, []
        self.readings = {impacto.NODE: CALM, 102: CALM, 103: CALM}

    def read(self):
        return None if self.readings is None else {who: dict(values) for who, values in self.readings.items()}

    def watch(self, **more):
        found = impacto.Vigia(103, 'Prueba en un clon', own=(103, 191), read=self.read, clock=lambda: self.now, **more)
        found.start()
        return found

    def looks(self, watch, times):
        for _ in range(times):
            self.now += 5
            watch.look()

    def book(self):
        return impacto.Libro().data


class Medir(Casa):
    def test_a_neighbour_that_suffers_brakes_first_and_stops_the_clone_only_if_it_goes_on(self):
        watch = self.watch(brake=lambda: self.asked.append('frena'), loosen=lambda: self.asked.append('suelta'), stop=lambda: self.asked.append('para'))
        self.readings[102] = BUSY
        self.looks(watch, impacto.NOTICED - 1)
        self.assertEqual(self.asked, [])                    # un pico suelto no es un problema
        self.looks(watch, 1)
        self.assertEqual((self.asked, watch.stopped), (['frena'], False))
        self.looks(watch, impacto.PATIENCE)
        self.assertEqual((self.asked, watch.stopped), (['frena', 'para'], True))

    def test_when_it_calms_down_the_brake_is_released(self):
        watch = self.watch(brake=lambda: self.asked.append('frena'), loosen=lambda: self.asked.append('suelta'), stop=lambda: self.asked.append('para'))
        self.readings[102] = BUSY
        self.looks(watch, impacto.NOTICED)
        self.readings[102] = CALM
        self.looks(watch, impacto.CALM)
        self.assertEqual(self.asked, ['frena', 'suelta'])

    def test_its_own_machine_does_not_count_as_a_neighbour(self):
        watch = self.watch(brake=lambda: self.asked.append('frena'))
        self.readings.update({103: BUSY, 191: BUSY})
        self.looks(watch, 20)
        self.assertEqual(self.asked, [])

    def test_what_was_already_like_that_before_starting_is_not_our_doing(self):
        self.readings[102] = BUSY
        watch = self.watch(brake=lambda: self.asked.append('frena'))
        self.looks(watch, 20)
        self.assertEqual(self.asked, [])

    def test_a_real_change_is_never_cut(self):
        watch = self.watch()
        self.readings[102] = dict(CALM, disco=100., memoria=90.)
        self.looks(watch, 200)
        self.assertFalse(watch.stopped)
        watch.finish()
        self.assertEqual(self.book()['incidentes'][-1]['hizo'], 'observado')

    def test_a_service_that_stops_answering_does_not_wait(self):
        health = {102: [({'x'}, {'web'}, {80}), (set(), set(), set())]}
        watch = self.watch(stop=lambda: self.asked.append('para'), brake=lambda: None, health=lambda ct: health[ct].pop(0) if ct in health else (set(), set(), set()), judge=t.worse)
        self.readings[102] = BUSY
        self.looks(watch, impacto.NOTICED)
        self.assertEqual(self.asked, ['para'])
        watch.finish()
        self.assertIn('web', self.book()['incidentes'][-1]['servicios'][0])

    def test_without_readings_nothing_is_claimed(self):
        self.readings = None
        watch = self.watch(brake=lambda: self.asked.append('frena'))
        self.looks(watch, 20)
        watch.finish()
        self.assertEqual((self.asked, self.book()['trabajos'][-1]['medido']), ([], False))

    def test_each_incident_is_written_down_with_who_noticed_and_what_was_done(self):
        watch = self.watch(brake=lambda: None, stop=lambda: None)
        self.readings[102] = BUSY
        self.looks(watch, impacto.NOTICED + impacto.PATIENCE)
        watch.finish()
        row = self.book()['incidentes'][-1]
        self.assertEqual((row['ct'], row['que'], row['vecinos'], row['hizo'], row['pico']['disco']), (103, 'Prueba en un clon', [102], 'parado', 85.))
        op = historial.Journal().operations()[-1]
        self.assertEqual((op['tipo'], op['resultado'], op['vecinos']), ('impacto', 'parado', [102]))

    def test_a_thread_does_it_alone_and_ends_with_the_job(self):
        self.readings[102] = CALM
        with impacto.Vigia(103, 'x', own=(103,), read=self.read, brake=lambda: self.asked.append('frena')) as watch:
            self.readings[102] = BUSY
            for _ in range(3000):
                if self.asked:
                    break
                impacto.time.sleep(.001)
        self.assertEqual(self.asked, ['frena'])
        self.assertFalse(watch.thread.is_alive())

    def test_a_broken_brake_does_not_break_the_job(self):
        def broken():
            raise OSError('x')
        watch = self.watch(brake=broken)
        self.readings[102] = BUSY
        self.looks(watch, impacto.NOTICED)
        watch.finish()
        self.assertEqual(self.book()['incidentes'][-1]['hizo'], 'observado')        # no se dice que frenó si no pudo


class Copias(Casa):
    def test_what_is_being_copied_goes_slowly_while_braked(self):
        slept = []
        impacto.breathe(1 << 20, slept.append)
        self.assertEqual(slept, [])
        watch = self.watch()
        self.readings[102] = BUSY
        self.looks(watch, impacto.NOTICED)
        impacto.breathe(1 << 20, slept.append)
        self.assertAlmostEqual(slept[0], 1 / impacto.SLOW)
        watch.finish()
        impacto.breathe(1 << 20, slept.append)
        self.assertEqual(len(slept), 1)

    def test_a_heavy_job_does_not_start_with_the_disk_saturated(self):
        self.assertFalse(impacto.pressed(self.read))
        self.readings[impacto.NODE] = BUSY
        self.assertTrue(impacto.pressed(self.read))
        self.readings = None
        self.assertFalse(impacto.pressed(self.read))

    def test_a_scheduled_change_waits_and_a_button_does_not(self):
        node = mock.Mock(host=lambda *a: '', pct=lambda *a: '')
        policy = politicas.Policy(dict(monitoring_ct=110), node)
        with mock.patch.object(impacto, 'pressed', return_value=True), mock.patch.object(policy, 'full', return_value=None):
            self.assertEqual(policy.decide(103, 'app', 'programada').code, 'carga')
            self.assertIsNone(policy.decide(103, 'app', 'boton'))

    def test_what_is_put_off_is_counted_once_a_day(self):
        for _ in range(5):
            impacto.postponed('Prueba del CT 103', NOW)
        impacto.postponed('Prueba del CT 102', NOW)
        self.assertEqual(impacto.told(NOW)['aplazados'], 2)
        self.assertEqual(impacto.told(NOW + 40 * 86400)['aplazados'], 0)


class Analisis(Casa):
    """El análisis de la madrugada también lee discos enteros: va despacio si alguien lo nota y no se pierde."""
    def test_what_goes_from_one_machine_to_another_is_paced(self):
        central, sent, paced = t.load('central', root / 'inventory/analisis-central.py'), [], []

        class Out:
            stdout = __import__('io').BytesIO(b'x' * 3_000_000)
            stdin = mock.Mock(write=sent.append)
            returncode = 0
            wait = poll = lambda self, timeout=None: 0
            __enter__, __exit__ = lambda self: self, lambda self, *a: None
        with mock.patch.object(central.subprocess, 'Popen', lambda *a, **k: Out()), mock.patch.object(central.impacto, 'breathe', paced.append):
            central.Node().pipe(102, ['docker', 'save', 'x'], 'cat > "$1"', '/var/tmp/x')
        self.assertEqual((sum(map(len, sent)), sum(paced)), (3_000_000, 3_000_000))

    def test_each_analysis_is_watched_and_waits_for_room(self):
        central, seen = t.load('central', root / 'inventory/analisis-central.py'), []
        with mock.patch.object(central, 'analyze_all', lambda *a: (1, 2)), mock.patch.object(central.impacto, 'hold', lambda: seen.append('espera')), \
                mock.patch.object(central.impacto, 'pressure', self.read):
            self.assertEqual(central.analyze(None, 103), (1, 2))
        self.assertEqual((seen, self.book()['trabajos'][-1]['que']), (['espera'], 'Análisis'))


class Presion(Casa):
    def test_reads_the_kernel_figures_of_the_node_and_of_each_machine(self):
        home = Path(self.tmp.name)
        for folder, name in ((home / 'proc/pressure', '{}'), (home / 'sys/fs/cgroup/lxc/102', '{}.pressure'), (home / 'sys/fs/cgroup/lxc/monitor', '{}.pressure')):
            folder.mkdir(parents=True)
            for what, some, full in (('io', 60, 41.5), ('memory', 9, 2), ('cpu', 33, 0)):
                (folder / name.format(what)).write_text(f'some avg10={some}.00 avg60=0.00 avg300=0.00 total=1\nfull avg10={full:.2f} avg60=0.00 avg300=0.00 total=1\n')
        self.assertEqual(getattr(impacto, "pressure_de_verdad", impacto.pressure)(home), {who: dict(disco=41.5, memoria=2., procesador=33.) for who in (impacto.NODE, 102)})
        self.assertIsNone(getattr(impacto, "pressure_de_verdad", impacto.pressure)(home / 'nada'))


class Clon(Casa):
    """La lección del CT 112: un clon que satura el disco se para, se borra y no cuenta como prueba fallida."""
    def setUp(self):
        super().setUp()
        self.node, self.kills = t.Node(), []
        self.box = t.sandbox(self.node)
        self.box.watch = lambda *args, **more: impacto.Vigia(*args, read=self.read, **more)

    def run_slowly(self, ct, *args, **more):
        """La orden del clon satura el disco hasta que alguien lo para."""
        if 'instala' not in ' '.join(args):
            return t.Node.run(self.node, ct, *args)
        self.readings[102] = BUSY
        for _ in range(5000):
            if ('pct', 'stop', str(ct)) in self.node.log:
                raise RuntimeError('el clon se ha parado')
            impacto.time.sleep(.001)
        raise AssertionError('nadie lo ha parado')

    def test_a_saturated_disk_stops_the_clone_and_it_is_not_a_failed_test(self):
        with mock.patch.object(self.node, 'run', self.run_slowly):
            found = self.box.probe(103, dict(online=[], start=['instala mucho']))
        self.assertEqual((found['ok'], found['tested'], found['parada']), (False, False, True))
        self.assertIn('Se ha parado', found['notes'][0])
        self.assertEqual([name for name, _ in self.node.cts.values() if name.startswith('sandbox-')], [])
        self.assertIn(('pct', 'delsnapshot'), [row[:2] for row in self.node.log])
        self.assertEqual(self.book()['incidentes'][-1]['hizo'], 'parado')

    def test_a_quiet_trial_leaves_its_measure_and_no_incident(self):
        self.assertTrue(self.box.probe(103, dict(online=[], start=['x']))['ok'])
        self.assertEqual((self.book().get('incidentes', []), self.book()['trabajos'][-1]['que']), ([], 'Prueba en un clon'))

    def test_the_brake_only_touches_the_clone(self):
        home = Path(self.tmp.name) / 'sys/fs/cgroup/lxc/191'
        home.mkdir(parents=True)
        (home / 'io.stat').write_text('252:31 rbytes=1 wbytes=2\n')
        for name in ('io.max', 'cpu.weight'):
            (home / name).write_text('')
        impacto.slow_down(191, home=Path(self.tmp.name))
        self.assertIn('252:31 rbps=', (home / 'io.max').read_text())
        impacto.slow_down(191, off=True, home=Path(self.tmp.name))
        self.assertIn('rbps=max', (home / 'io.max').read_text())


class Panel(Casa):
    def test_the_summary_has_the_last_measure_and_the_incidents(self):
        watch = self.watch(brake=lambda: None)
        self.readings[102] = BUSY
        self.looks(watch, impacto.NOTICED)
        watch.finish()
        found = impacto.told(self.now)
        self.assertEqual((found['frenados'], found['parados'], len(found['incidentes'])), (1, 0, 1))
        self.assertEqual(json.loads(json.dumps(found)), found)
        impacto.measured(self.now, self.read)
        self.assertEqual(impacto.told(self.now)['ahora']['peor'], [102, 'disco', 85.])


if __name__ == '__main__':
    unittest.main()
