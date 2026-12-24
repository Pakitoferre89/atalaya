"""monitoring-71.py y su instalador, con código legible: qué ficheros pone y cómo vuelve atrás."""
import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
KIT = ROOT / 'v7/root/opt/monitor-compose'
# Huella de cada fichero que instalaba la versión empaquetada en Base64 (sin los tres que iban atrasados).
BEFORE = {
    'agent.sh':
        '88ae62eb794c0c4217c3f56e8f7f8637162dfc3db6dd40a2aa4cd6a376e7ff3a',
    'registro.py':
        '411251a65fc7b01c02372fe57ebead895a584934d08747b2c03683042c48dc4c',
    'retirar.sh':
        '094e567a8be4756d937c5600e2a87a81c16083259abadd724b389b21527ea21b',
    'avisos.py':
        'ca1905d9e97ca9a177d1dfd5dce17abee5070c0ec891bcce61c02e73774a6ea8',
    'nodo.py':
        'f4e5bfcdfc9fecee632b0d352943ed568c7f3a2c6540c2d5500426e04b1a2bb2',
    'network.py':
        '3b5b385eb880902fb314c1bfd5dce0e75048cc4555a635d8353378591b54545d',
    'conf/rules.yml':
        '515768cd4f226eb6b536d825c9b44795fb94da461dd1f5e54490a8df0a41c0fa',
    'app/collector.py':
        '1c916ee6676a670b904b208b49d76d139744b363256d04355ec30a8dfe9ef22a',
    '/usr/local/bin/monitoring':
        'b8c2108e3d02ef9307c9478d8122a5637a10bcd11678ab8f463fa32bb902cd29',
    'dashboards/servicios.json':
        'c0a6e0c2ad65338ca7ac782cee8a3a8a2f758691e3cdbbef58328fc3819a7038',
    'dashboards/web.json':
        '7406bcd3ed93514fb5b30d6a2d5c6c01977dcf1f46f38738f30034f7acb78a6d',
    'dashboards/equipos.json':
        '42b2ea53c1d5e8e6dcfc225a609ce9294986739d24c69fd914f49266161c759a',
    'dashboards/red.json':
        'b1000a8f9454a601e60296f3b0bae586fc4720802489e622b098dae84c4d51cd',
    'dashboards/incidencias.json':
        '6016eb82df32c644ac25c93931c6faedd774453f5e68485645fbce3f0b0b35fd',
    'dashboards/npm.json':
        '3526f2be4ce0cb03bc102e7b8f0f016b493a4f11cea534269511c9c684e2c4c3',
    'dashboards/agentes.json':
        '6c07f37a00f8812f6c011565d4e19186dc6f0f12424b81f638e3bf18139f337a',
    'dashboards/inicio.json':
        '20e32d22747abac70376d6cbb36f58d39e534395d5a8f4c0f45aae2040c53c72',
    'dashboards/conexiones.json':
        '4fc10377852746d0a6e9ed2fa74b35ce1f936fde5ce1252f4ca2d87c1525343d',
    'dashboards/salud.json':
        '0a0803a774010cfaa4157b8262a5dee2beb1480ed67ffe44c67cd63894382e60',
    'dashboards/pve.json':
        'd1487f9acc2d11b193cd7cfd44833d6c9c77f75fecf269c6adeb1d115eb876f3',
}
RENEWED = {'agent.py', 'consola.py', 'guard-v4/guard.py'}     # ahora salen de v7/root, que es lo que corre


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


actions = load('monitoring71', 'monitoring-71.py')


class Contents(unittest.TestCase):
    def test_it_installs_the_same_as_the_packed_version(self):
        now = actions.contents()
        self.assertEqual(set(now), set(BEFORE) | RENEWED)
        for name, print_ in BEFORE.items():
            self.assertEqual(hashlib.sha256(now[name].encode()).hexdigest(), print_, name)

    def test_the_three_that_were_behind_are_the_current_ones(self):
        now = actions.contents()
        for name in RENEWED:
            self.assertEqual(now[name], (KIT / name).read_text(encoding='utf-8'))

    def test_what_travels_to_the_container_carries_everything(self):
        source = actions.program()
        found = next(node.value for node in ast.parse(source).body
                     if isinstance(node, ast.Assign) and node.targets[0].id == 'DATA')
        self.assertEqual(ast.literal_eval(found), actions.contents())

    def test_without_its_files_it_says_so_and_does_nothing(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(actions, 'HERE', Path(folder)), \
                self.assertRaises(SystemExit) as stop:
            actions.contents()
        self.assertIn('agent.py', str(stop.exception))


class Calling(unittest.TestCase):
    def call(self, *args):
        calls = []

        def run(command, **options):
            calls.append((command, options.get('input')))
            return mock.Mock(returncode=0)
        with mock.patch.object(sys, 'argv', ['monitoring-71.py', *args]), \
                mock.patch.object(actions.subprocess, 'run', run), \
                mock.patch.object(actions.shutil, 'which', lambda _: '/usr/sbin/pct'), \
                mock.patch.object(actions.os, 'geteuid', lambda: 0, create=True), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            actions.main()
        return calls, stop.exception.code

    def test_the_same_orders_as_always(self):
        for action in ('revisar', 'instalar', 'estado', 'revertir'):
            calls, code = self.call(action, '210')
            self.assertEqual((calls[0][0], code), (['pct', 'exec', '210', '--', 'python3', '-', action], 0))
            compile(calls[0][1], 'instalador', 'exec')
        self.assertEqual(self.call()[0][0][0][2:], ['110', '--', 'python3', '-', 'revisar'])

    def test_anything_else_is_refused(self):
        for args in (('borrar',), ('instalar', '110; rm')):
            calls, code = self.call(*args)
            self.assertEqual(calls, [])
            self.assertIn('revisar | instalar', code)


class Installer(unittest.TestCase):
    """El instalador de verdad, sobre una copia de Monitoring y con Docker y systemd fingidos."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.home = self.root / 'opt/monitor-compose'
        for name in ('compose.yaml', 'npm.py', 'app/collector.py', 'guard-v4/guard.py', 'conf/rules.yml',
                     'agent.py', 'dashboards/agentes.json', 'dashboards/npm.json'):
            self.put(name, (KIT / name).read_bytes())
        for name in ('runtime/installed', 'runtime/collector/network.json', 'runtime/collector/pve.json',
                     'runtime/collector/keys/npm.key', 'runtime/inventory/npm.report'):
            self.put(name, b'{}')
        self.calls, self.broken = [], None

    def put(self, name, data):
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def snapshot(self):
        return {path.relative_to(self.root).as_posix(): path.read_bytes() for path in self.root.rglob('*')
                if path.is_file() and 'respaldo' not in path.as_posix() and path.suffix != '.lock'}

    def run_action(self, action):
        def run(command, **options):
            command = list(command)
            self.calls.append(command)
            if self.broken and self.broken in command:
                self.broken = None
                raise subprocess.CalledProcessError(1, command)
            return mock.Mock(returncode=0)

        def answer(command, **options):
            command = list(command)
            return (json.dumps(dict(name='infra-monitor', services=dict(collector=dict(volumes=[]))))
                    if 'config' in command else '123\n')
        lock = types.SimpleNamespace(flock=lambda *_: None, LOCK_EX=2, LOCK_NB=4)
        out = io.StringIO()
        with mock.patch.dict(sys.modules, fcntl=lock), contextlib.redirect_stdout(out):
            installer = load('instalador', 'upgrade/instalador.py')
            with mock.patch.object(installer, 'ROOT', self.root), \
                    mock.patch.object(installer, 'DATA', actions.contents()), \
                    mock.patch.object(installer.subprocess, 'run', run), \
                    mock.patch.object(installer.subprocess, 'check_output', answer), \
                    mock.patch.object(installer.shutil, 'disk_usage', lambda _: mock.Mock(free=1 << 40)):
                installer.main(action)
        return out.getvalue()

    def test_reviewing_changes_nothing(self):
        before = self.snapshot()
        text = self.run_action('revisar')
        self.assertEqual(self.snapshot(), before)
        self.assertIn('app/collector.py', text)
        self.assertFalse([call for call in self.calls if 'stop' in call or 'up' in call or 'restart' in call])

    def test_it_installs_and_goes_back(self):
        before = self.snapshot()
        self.run_action('instalar')
        now = self.snapshot()
        self.assertEqual(now['opt/monitor-compose/app/collector.py'],
                         (ROOT / 'upgrade/collector.py').read_bytes().replace(b'\r\n', b'\n'))
        self.assertIn('usr/local/bin/monitoring', now)
        self.assertIn('./app/collector.py:/app/collector.py:ro', now['opt/monitor-compose/compose.yaml'].decode())
        self.assertIn(['systemctl', 'start', 'infra-guard.timer'], self.calls)
        self.run_action('revertir')
        self.assertEqual(self.snapshot(), before)

    def test_a_new_house_has_nothing_connected_yet(self):
        """Recién instalado no hay Proxmox ni NPM: se conectan después, desde la consola."""
        for name in ('pve.json', 'keys/npm.key'):
            (self.home / 'runtime/collector' / name).unlink()
        (self.home / 'runtime/inventory/npm.report').unlink()
        self.run_action('instalar')
        self.assertTrue((self.home / 'respaldo-71/plan').exists())

    def test_without_the_program_itself_it_is_refused(self):
        (self.home / 'compose.yaml').unlink()
        with self.assertRaises(SystemExit) as stop:
            self.run_action('instalar')
        self.assertIn('compose.yaml', str(stop.exception))

    def check(self, registered, cards, keys):
        """Lo que se comprueba dentro del collector, con esas métricas y esas claves."""
        lines = ['infra_registrado{a="%d"} 1' % n for n in range(registered)] + ['infra_ficha{a="%d"} 1' % n for n in range(cards)]
        page = mock.Mock(read=lambda: '\n'.join(lines).encode())
        with mock.patch.dict(sys.modules, fcntl=types.SimpleNamespace()):
            source = load('instalador', 'upgrade/instalador.py').CHECK
        with mock.patch('urllib.request.urlopen', lambda *_, **__: page), mock.patch.object(Path, 'read_text', lambda *_, **__: "emit('ficha',"), \
                mock.patch.object(Path, 'glob', lambda *_: iter(keys)), contextlib.redirect_stdout(io.StringIO()):
            exec(source, {})

    def test_no_agents_is_fine_only_if_none_was_registered(self):
        self.check(0, 0, [])
        self.check(2, 2, ['a.key', 'b.key'])
        for wrong in ((0, 0, ['npm.key']), (2, 1, ['a.key', 'b.key'])):
            with self.assertRaises(AssertionError):
                self.check(*wrong)

    def test_if_something_fails_everything_goes_back(self):
        before, self.broken = self.snapshot(), 'restart'
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_action('instalar')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.home / 'respaldo-71').exists())

    def test_a_backup_already_made_is_still_understood(self):
        """El formato de «respaldo-71» que dejó la versión empaquetada."""
        self.put('respaldo-71/plan', json.dumps([['agent.py', 0o644], ['nuevo.py', None]]).encode())
        self.put('respaldo-71/0', b'viejo')
        self.put('nuevo.py', b'sobra')
        self.run_action('revertir')
        self.assertEqual((self.home / 'agent.py').read_bytes(), b'viejo')
        self.assertFalse((self.home / 'nuevo.py').exists())

    def test_a_second_install_is_refused(self):
        self.run_action('instalar')
        before = self.snapshot()
        with self.assertRaises(SystemExit) as stop:
            self.run_action('instalar')
        self.assertIn('respaldo 7.1', str(stop.exception))
        self.assertEqual(self.snapshot(), before)


class Readable(unittest.TestCase):
    def test_no_packed_code_comes_back(self):
        """Lo que no se puede leer no se puede revisar: ni gzip en Base64 ni líneas enormes de texto."""
        publicar = load('publicar', 'publicar.py')
        for name in publicar.files(ROOT):
            if name.endswith(('.py', '.sh')):
                text = (ROOT / name).read_text(encoding='utf-8')
                self.assertIsNone(re.search(r'[A-Za-z0-9+/=]{300,}', text), name)


if __name__ == '__main__':
    unittest.main()
