import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('ajustes', ROOT / 'ajustes.py')
ajustes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ajustes)


class Sandbox(unittest.TestCase):
    def test_the_test_clone_is_off_and_manual_until_the_owner_says_otherwise(self):
        cfg = ajustes.load(Path(tempfile.gettempdir()) / 'no-existe-atalaya.json')
        self.assertEqual(cfg['sandbox'], {'activo': False, 'automatico': False})


class Load(unittest.TestCase):
    def test_the_limit_has_a_default_and_can_be_changed(self):
        cfg = ajustes.load(Path(tempfile.gettempdir()) / 'no-existe-atalaya.json')
        self.assertEqual(cfg['carga'], {'maxima': 5.0})

    def test_calm_does_not_wait_when_the_wait_is_zero(self):
        slept = []
        self.assertFalse(ajustes.calm(5, 0, sleep=slept.append, load=lambda: 9))
        self.assertEqual(slept, [])
        self.assertTrue(ajustes.calm(5, 0, load=lambda: 2))

    def test_it_waits_in_steps_and_gives_up(self):
        now = [0]
        sleep = lambda seconds: now.__setitem__(0, now[0] + seconds)
        self.assertFalse(ajustes.calm(5, 600, sleep=sleep, clock=lambda: now[0],
                                      load=lambda: 9, step=300))
        self.assertEqual(now[0], 600)

    def test_no_reading_means_calm(self):
        self.assertEqual(ajustes.load5(Path('/no/existe/loadavg')), 0.0)


class Hour(unittest.TestCase):
    def test_a_wrong_hour_is_not_guessed(self):
        for wrong in (dict(hora='7'), dict(hora='25:00'), dict(hora='07:00', minutos=0),
                      dict(hora='07:00', minutos='mucho'), dict(hora=7), 'a las siete'):
            with self.subTest(wrong), self.assertRaises(SystemExit):
                ajustes.hour(dict(horario=wrong))

    def test_without_saying_it_is_half_past_four(self):
        self.assertEqual(ajustes.hour(ajustes.DEFAULTS), (4, 30, 150 * 60))
        self.assertEqual(ajustes.hour(dict(horario=dict(hora='07:00'))), (7, 0, 150 * 60))


class OwnContainers(unittest.TestCase):
    def test_a_project_names_its_containers_by_folder_and_service(self):
        cfg = {'despliegues': {
            'tienda': {'folder': '/root/tienda', 'service': 'app'},
            'club': {'folder': '/opt/Club', 'service': 'back bot front'}}}
        pattern = ajustes.own_pattern(cfg)
        import re
        for name in ('tienda-app-1', 'club-back-1', 'club-bot-2', 'club-front-1'):
            self.assertTrue(re.fullmatch(pattern, name), name)
        for name in ('tienda-db-1', 'club-mysql-1', 'otra-app-1'):
            self.assertFalse(re.fullmatch(pattern, name), name)

    def test_without_projects_it_matches_nothing(self):
        self.assertEqual(ajustes.own_pattern({'despliegues': {}}), '')


class Loading(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'sub' / 'config.json'

    def test_a_new_install_knows_nothing_about_anyone(self):
        cfg = ajustes.load(self.path)
        self.assertEqual((cfg['monitoring_ct'], cfg['monitoring_ip']), (110, ''))
        for key in ('apps', 'despliegues'):
            self.assertEqual(cfg[key], {})
        for key in ('no_parchear', 'acortar', 'piezas', 'ips_propias'):
            self.assertEqual(cfg[key], [])
        self.assertEqual((cfg['webs'], cfg['ia_diagnostico'], cfg['ia_arreglo_automatico']),
                         ({}, True, True))

    def test_what_is_saved_comes_back_over_the_defaults(self):
        ajustes.save({'monitoring_ip': '10.0.0.5'}, self.path)
        cfg = ajustes.load(self.path)
        self.assertEqual((cfg['monitoring_ip'], cfg['monitoring_ct']), ('10.0.0.5', 110))

    def test_a_broken_file_stops_instead_of_using_defaults(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text('{mal', encoding='utf-8')
        with self.assertRaises(SystemExit):
            ajustes.load(self.path)

    def test_the_panel_address_comes_from_monitoring(self):
        self.assertEqual(ajustes.grafana({'monitoring_ip': '10.0.0.5'}), 'https://10.0.0.5')
        self.assertEqual(ajustes.grafana({'monitoring_ip': ''}), '')


class Unconfigured(unittest.TestCase):
    """Recién descargado, sin configurar: no apunta a ningún equipo de nadie."""

    def module(self, path):
        # Las piezas del bot leen la configuración al cargarse: aquí se cargan de nuevo.
        kept = {name: module for name, module in sys.modules.items() if name.split('.')[0] == 'bot'}
        self.addCleanup(lambda: ([sys.modules.pop(n) for n in list(sys.modules) if n.split('.')[0] == 'bot'], sys.modules.update(kept)))
        for name in [name for name in sys.modules if name.split('.')[0] == 'bot']:
            del sys.modules[name]
        with mock.patch.dict(os.environ, {'ATALAYA_CONFIG': str(ROOT / 'no-existe.json')}):
            spec = importlib.util.spec_from_file_location(path.replace('/', '_'), ROOT / path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def test_the_approvals_touch_nothing(self):
        app = self.module('aprobaciones.py')
        from bot import comun, textos
        self.assertEqual((app.APPS, app.DEPLOY, comun.PANEL), ({}, {}, ''))
        self.assertNotIn('Abrir panel', str(textos.links([])))

    def test_the_analysis_has_no_fixed_exceptions(self):
        self.assertEqual(self.module('inventory/analisis-central.py').NEVER_PATCH, set())


class Travelling(Unconfigured):
    """Lo que se envía a un contenedor va al CT y a la dirección de la configuración."""

    def sent(self, path, **config):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        chosen = Path(folder.name) / 'config.json'
        chosen.write_text(json.dumps(config), encoding='utf-8')
        module = self.module(path)
        calls = []

        def run(command, **options):
            calls.append((command, options.get('input') or ''))
            return mock.Mock(returncode=0)
        patches = (mock.patch.dict(os.environ, {'ATALAYA_CONFIG': str(chosen)}),
                   mock.patch('subprocess.run', run))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return module, calls

    def test_the_dashboards_go_to_the_chosen_container(self):
        for path in ('grafana-elite.py', 'grafana-seguridad.py', 'cloudflare-ip.py'):
            module, calls = self.sent(path, monitoring_ct=205, acortar=['club_'])
            with mock.patch.object(sys, 'argv', [path, 'instalar']):
                module.main()
            self.assertEqual(calls[0][0][:3], ['pct', 'exec', '205'], path)
            if path == 'grafana-elite.py':
                self.assertIn("\nACORTAR = ['club_']\n", calls[0][1])

    def test_the_small_patches_too(self):
        for path in ('grafana-inventario.py', 'grafana-nombres.py', 'grafana-nombres-proxmox.py',
                     'grafana-ip-browserleaks.py'):
            _, calls = self.sent('ajustes.py', monitoring_ct=205)
            scope = {'__name__': '__main__', '__file__': str(ROOT / path)}
            with mock.patch.object(sys, 'argv', [path, 'revisar']):
                exec(compile((ROOT / path).read_bytes(), path, 'exec'), scope)
            self.assertEqual(calls[0][0][:3], ['pct', 'exec', '205'], path)

    def test_the_alerts_are_copied_with_the_address_in_them(self):
        module, calls = self.sent('telegram-elite.py', monitoring_ct=205, monitoring_ip='10.0.0.5')
        module.node('actualizar')
        command, source = calls[0]
        self.assertEqual(command[:3], ['pct', 'exec', '205'])
        self.assertIn("\nGRAFANA = 'https://10.0.0.5'\n", source)
        self.assertIn("\nMONITORING = '10.0.0.5'\n", source)

    def test_the_alerts_need_to_know_where_monitoring_is(self):
        module, calls = self.sent('telegram-elite.py')
        with self.assertRaises(SystemExit):
            module.node('actualizar')
        self.assertEqual(calls, [])


class Panels(Unconfigured):
    def test_names_are_only_shortened_when_asked(self):
        plain = self.module('grafana-elite.py')
        self.assertNotIn('replace', plain.PROJECT)
        source = ajustes.localize((ROOT / 'grafana-elite.py').read_text(encoding='utf-8'),
                                  ACORTAR=['club_'])
        scope = {'__name__': 'x', '__file__': str(ROOT / 'grafana-elite.py')}
        exec(compile(source, 'grafana-elite.py', 'exec'), scope)
        self.assertEqual(scope['PROJECT'].count('replace "club_" ""'), 2)


class Neighbours(unittest.TestCase):
    """El análisis vive en inventory/ y sus vecinos, en la carpeta de arriba."""

    def test_the_agent_installer_is_found_one_folder_up(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'inventory').mkdir()
            (root / 'agente.py').write_text('x', encoding='utf-8')
            loader = Unconfigured()
            central = loader.module('inventory/analisis-central.py')
            loader.doCleanups()
            found = central.beside('agente.py', root / 'inventory')
            self.assertEqual(Path(found), root / 'agente.py')


class Localizing(unittest.TestCase):
    """Lo que viaja a un contenedor lleva ya puestos sus valores."""

    def test_the_constant_is_rewritten_and_nothing_else(self):
        source = "A = 'x'\nGRAFANA = ''   # panel\nB = GRAFANA\n"
        result = ajustes.localize(source, GRAFANA="https://10.0.0.5/'a")
        scope = {}
        exec(result, scope)
        self.assertEqual((scope['B'], scope['A']), ("https://10.0.0.5/'a", 'x'))

    def test_a_missing_constant_is_an_error(self):
        with self.assertRaises(ValueError):
            ajustes.localize('A = 1\n', GRAFANA='x')


if __name__ == '__main__':
    unittest.main()
