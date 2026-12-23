"""El cerebro: contesta bien, y lo que contesta mal no pasa del núcleo."""
import contextlib
import io
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import simulador
from bot import cerebro

ROOT = Path(__file__).resolve().parent.parent
ORDER = dict(casos=[dict(firma='a', urgencia=1, veces=0, desde=1), dict(firma='b', urgencia=2, veces=0, desde=1)])


def says(value):
    return mock.patch.object(cerebro, 'cage', lambda *a, **k: value if isinstance(value, str) else json.dumps(value))


class Casos(unittest.TestCase):
    def test_its_own_cases_pass(self):
        self.assertEqual(cerebro.review(), {})

    def test_every_function_has_a_case(self):
        self.assertEqual({c['funcion'] for c in cerebro.cases()}, {'plantear', 'ordenar', 'recordar', 'contar'})

    def test_a_worse_brain_does_not_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ('pensar.py', 'casos.json'):
                shutil.copy(cerebro.HOME / name, folder)
            path = Path(folder) / 'pensar.py'
            path.write_text(path.read_text(encoding='utf-8').replace("- 25 * c['veces']", ''), encoding='utf-8')
            self.assertEqual(list(cerebro.review(folder)), ['lo ya mirado cede el paso'])


class Desconfiar(unittest.TestCase):
    """Lo que contesta se trata como si viniera de fuera."""

    def quiet(self, name, data):
        with contextlib.redirect_stderr(io.StringIO()):
            return cerebro.think(name, data)

    def test_it_cannot_name_what_it_was_not_given(self):
        for lie in (['z'], ['a', 'a'], 'a', {'a': 1}, [['a']], None, [None], 'no es json {'):
            with self.subTest(lie=lie), says(lie):
                self.assertEqual(self.quiet('ordenar', ORDER), ['b', 'a'])          # el núcleo, por urgencia

    def test_what_it_forgets_is_not_lost(self):
        with says(['a']):
            self.assertEqual(self.quiet('ordenar', ORDER), ['a', 'b'])

    def test_a_card_has_a_shape(self):
        data = dict(resuelta=False, decision=dict(causa='c', explicacion='e'), accion=dict(estado='persona', que='q'))
        for lie in ([], [['x' * 41, 'y']], [['a', 'y' * 1201]], [['a', '']], [['a', 3]], [['a', 'b']] * 9, 'hola', [['a']]):
            with self.subTest(lie=str(lie)[:40]), says(lie):
                self.assertEqual(self.quiet('contar', data), [['Qué he averiguado', 'e'], ['Qué queda', 'q']])

    def test_if_it_is_down_work_goes_on(self):
        for failure in (RuntimeError('x'), FileNotFoundError('systemd-run'), cerebro.subprocess.TimeoutExpired('x', 1)):
            with self.subTest(failure=type(failure).__name__), mock.patch.object(cerebro, 'cage', side_effect=failure):
                self.assertEqual(self.quiet('ordenar', ORDER), ['b', 'a'])
                found = self.quiet('plantear', dict(que='q', equipo='e', datos='d', vias={'base': 'x'}, pistas=[]))
                self.assertIn('base: x', found['apertura'])
                self.assertEqual(self.quiet('recordar', dict(caso=dict(firma='a'), entradas=[dict(firma='a'), dict(firma='b')])), ['a'])

    def test_too_much_talk_is_not_read(self):
        with says(json.dumps(['a' * 300_000])):
            self.assertEqual(self.quiet('ordenar', ORDER), ['b', 'a'])

    def test_a_case_that_fails_says_what(self):
        case = dict(nombre='x', funcion='ordenar', entrada=ORDER, espera=[['', 'igual', ['a', 'b']]])
        self.assertIn('igual', cerebro.misses(case)[0])
        self.assertTrue(cerebro.misses(dict(case, espera=[['9', 'igual', 1]])))
        self.assertTrue(cerebro.misses(dict(case, espera=[['', 'inventada', 1]])))


class Jaula(unittest.TestCase):
    def test_nothing_runs_outside_it(self):
        done = mock.Mock(returncode=1, stderr='no se puede', stdout='')
        with mock.patch.object(cerebro.subprocess, 'run', return_value=done) as run, self.assertRaisesRegex(RuntimeError, 'no se puede'):
            REAL['cage'](['/usr/bin/python3', 'x'])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][0], 'systemd-run')

    def test_the_cage_has_every_bar(self):
        for bar in ('DynamicUser=yes', 'PrivateNetwork=yes', 'ProtectSystem=strict', 'ProtectHome=tmpfs', 'NoNewPrivileges=yes', 'CapabilityBoundingSet='):
            self.assertIn(bar, cerebro.CAGE)

    def test_a_silent_or_broken_probe_is_not_a_good_cage(self):
        self.assertEqual(cerebro.escapes(lambda *a: 'fin\n'), [])
        self.assertEqual(cerebro.escapes(lambda *a: 'es root\nfin\n'), ['es root'])
        self.assertTrue(cerebro.escapes(lambda *a: ''))

    def test_the_core_never_imports_it(self):
        for path in (*ROOT.glob('*.py'), *ROOT.glob('bot/*.py')):
            self.assertIsNone(re.search(r'^\s*(?:from|import)\s+(?:cerebro\.|pensar|cerebro import pensar)', path.read_text(encoding='utf-8'), re.M), path.name)

    def test_the_brain_only_uses_what_it_cannot_hurt_with(self):
        found = set(re.findall(r'^\s*(?:from|import)\s+(\w+)', (cerebro.HOME / 'pensar.py').read_text(encoding='utf-8'), re.M))
        self.assertLessEqual(found, {'json', 're', 'sys'})


REAL = {}
with contextlib.suppress(ImportError):
    import importlib.util
    spec = importlib.util.spec_from_file_location('cerebro_de_verdad', ROOT / 'bot' / 'cerebro.py')
    real = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(real)
    REAL['cage'] = real.cage
assert simulador.sin_jaula is cerebro.cage

if __name__ == '__main__':
    unittest.main()
