"""El menú y el instalador, con pct y whiptail simulados."""
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('atalaya', ROOT / 'atalaya.py')
atalaya = importlib.util.module_from_spec(spec)
spec.loader.exec_module(atalaya)

CTS = ('VMID       Status     Lock         Name\n100        running                 adguard\n'
       '205        running                 monitoring\n206        running                 agentes\n'
       '300        stopped                 viejo\n')

# Cómo lleva hoy su configuración una instalación hecha a mano.
INSTALLED = """
APPS = {
    'adguard': dict(ct=100, title='AdGuard', space=1000),
    'npm': dict(ct=101, title='NPM', space=2000),
}
DEPLOY = {'tienda': dict(ct=102, repo='usuario/tienda', folder='/root/tienda', service='app',
                         space=3000, market=True)}
def short(repo):
    return str(repo).replace('club_', '')
"""


class Host:
    def __init__(self):
        self.commands, self.answers, self.fail = [], {}, ()

    def __call__(self, *command, capture=False, check=True, **options):
        self.commands.append(list(command))
        line = ' '.join(command)
        if check and any(part in line for part in self.fail):
            raise subprocess.CalledProcessError(1, command)
        for part, answer in self.answers.items():
            if part in line:
                return answer
        return ''

    def lines(self):
        return [' '.join(c) for c in self.commands]


class Screen:
    """Responde por orden a lo que se le pregunte."""

    def __init__(self, *answers):
        self.replies, self.asked = list(answers), []

    def _next(self, text):
        self.asked.append(text)
        return self.replies.pop(0)

    def menu(self, title, text, items):
        return self._next(title)

    def checklist(self, title, text, items):
        return self._next(title)

    def ask(self, text, default=''):
        answer = self._next(text)
        return default if answer == '' else answer

    def yes(self, text):
        return self._next(text)

    def show(self, text):
        self.asked.append(text)


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        patch = mock.patch.dict(os.environ, {'ATALAYA_CONFIG': str(self.folder / 'config.json')})
        patch.start()
        self.addCleanup(patch.stop)
        self.host = Host()
        self.host.answers = {'pct list': CTS, 'hostname -I': '10.0.0.5 172.17.' '0.1\n'}

    def app(self, *answers):
        return atalaya.Atalaya(self.host, Screen(*answers))

    def config(self):
        return atalaya.ajustes.load()


class Adopting(Base):
    def test_what_is_installed_by_hand_is_read_and_nothing_is_touched(self):
        old = self.folder / 'aprobaciones.py'
        old.write_text(INSTALLED, encoding='utf-8')
        app = self.app('205', '', '206', True)
        app.adopt(old)
        cfg = self.config()
        self.assertEqual((cfg['monitoring_ct'], cfg['monitoring_ip'], cfg['agentes_nombre']),
                         (205, '10.0.0.5', 'agentes'))
        self.assertEqual(cfg['apps'], {'adguard': 100, 'npm': 101})
        self.assertEqual(cfg['despliegues']['tienda']['folder'], '/root/tienda')
        self.assertEqual(cfg['acortar'], ['club_'])
        self.assertEqual(cfg['no_parchear'], [102])      # lo de mercado no se parchea solo
        for line in self.host.lines():
            self.assertRegex(line, r'^(pct list|pct exec \d+ -- (hostname|test|sh -c .?command))')

    def test_without_the_final_yes_nothing_is_saved(self):
        app = self.app('205', '', '206', False)
        app.adopt(self.folder / 'no-existe.py')
        self.assertFalse((self.folder / 'config.json').exists())


class Protected(Base):
    """Lo que hoy no se parchea solo no puede empezar a parchearse al adoptar."""

    def test_the_exceptions_of_the_installed_analysis_are_kept(self):
        (self.folder / 'aprobaciones.py').write_text(INSTALLED, encoding='utf-8')
        (self.folder / 'analisis-central.py').write_text('NEVER_PATCH = {103, 108}\n',
                                                        encoding='utf-8')
        app = self.app('205', '', '0', True)
        app.adopt(self.folder / 'aprobaciones.py')
        self.assertEqual(self.config()['no_parchear'], [102, 103, 108])


class Detecting(Base):
    def test_the_cloudflare_piece_is_found_by_its_own_backup(self):
        app = self.app('205', '', '0', True)
        app.adopt(self.folder / 'no-existe.py')
        source = (ROOT / 'cloudflare-ip.py').read_text(encoding='utf-8')
        name = source.split("GUARD.with_name('")[1].split("'")[0]
        self.assertTrue(any(name in line for line in self.host.lines()))


class Installing(Base):
    def test_from_scratch_creates_the_containers_and_runs_each_installer(self):
        self.host.answers = {'pct list': CTS, 'hostname -I': '10.0.0.9\n',
                             'pvesm status': 'Name Type Status\nlocal-lvm lvmthin active\n',
                             'pveam available': 'system debian-13-standard_13.1-1_amd64.tar.zst\n'}
        app = self.app(['telegram', 'agentes'],                       # casillas
                       '210', 'monitoring', 'local-lvm', 'vmbr0', 'dhcp',
                       '211', 'agentes', 'local-lvm', 'vmbr0', 'dhcp',
                       True)                                          # confirmar
        app.install()
        lines = self.host.lines()
        first = lambda part: next(i for i, line in enumerate(lines) if part in line)
        self.assertLess(first('pct create 210'), first('bash /opt/monitor-compose/install.sh'))
        self.assertLess(first('install.sh'), first('monitoring-71.py instalar 210'))
        self.assertLess(first('grafana-seguridad.py instalar'), first('grafana-elite.py instalar'))
        self.assertLess(first('grafana-elite.py instalar'), first('telegram-elite.py instalar'))
        self.assertLess(first('pct create 211'), first('propuesta.py instalar'))
        self.assertFalse(any('aprobaciones.py instalar' in line for line in lines))
        cfg = self.config()
        self.assertEqual((cfg['monitoring_ct'], cfg['monitoring_ip']), (210, '10.0.0.9'))
        self.assertEqual(cfg['piezas'], ['base', 'telegram', 'agentes'])

    def test_a_number_already_in_use_is_never_reused(self):
        app = self.app([], '100', 'monitoring', 'local-lvm', 'vmbr0', 'dhcp', True)
        with self.assertRaises(SystemExit):
            app.install()
        self.assertFalse(any('pct create' in line for line in self.host.lines()))

    def test_saying_no_at_the_end_touches_nothing(self):
        app = self.app([], '210', 'monitoring', 'local-lvm', 'vmbr0', 'dhcp', False)
        app.install()
        self.assertFalse(any('create' in line for line in self.host.lines()))

    def test_one_piece_failing_does_not_hide_the_rest(self):
        self.host.fail = ('telegram-elite.py',)
        app = self.app()
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS, monitoring_ip='10.0.0.5'))
        failed = app.run_pieces(['telegram', 'cve'])
        self.assertEqual(failed, ['telegram'])
        self.assertTrue(any('analisis-central.py programar' in l for l in self.host.lines()))
        self.assertEqual(self.config()['piezas'], ['cve'])


class Removing(Base):
    def test_removing_a_piece_uses_its_own_way_back(self):
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS, piezas=['base', 'telegram']))
        app = self.app(True)
        app.remove('telegram')
        self.assertTrue(any('telegram-elite.py revertir' in l for l in self.host.lines()))
        self.assertEqual(self.config()['piezas'], ['base'])
        self.assertFalse(any('destroy' in l for l in self.host.lines()))


class Settings(Base):
    def setUp(self):
        super().setUp()
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS, piezas=['botones']))

    def test_a_project_to_deploy_is_added_from_the_menu(self):
        app = self.app('usuario/tienda', '102', '/root/tienda', 'app', '3000', True)
        app.add_project()
        self.assertEqual(self.config()['despliegues']['tienda'], dict(
            ct=102, repo='usuario/tienda', folder='/root/tienda', service='app', space=3000,
            market=True))
        self.assertIn(['systemctl', 'try-restart', 'aprobaciones.service'], self.host.commands)

    def test_a_folder_owned_by_someone_else_is_noticed(self):
        self.host.answers['stat -c %U'] = 'ana\n'
        app = self.app('usuario/q', '109', '/home/ana/q', 'q', '1500', False)
        app.add_project()
        self.assertTrue(self.config()['despliegues']['q']['foreign'])

    def test_bad_input_changes_nothing(self):
        for answers in (('sin-barra',), ('usuario/q', '109', 'relativa'),
                        ('usuario/q', '109', '/opt/q; rm -rf /')):
            with self.assertRaises(SystemExit):
                self.app(*answers).add_project()
        self.assertEqual(self.config()['despliegues'], {})

    def test_a_schedule_is_changed_without_editing_the_unit(self):
        written = {}
        app = self.app('analisis-cve-parches', '*-*-* 03:30')
        app.write = lambda path, text: written.update({Path(path).as_posix(): text})
        app.schedule()
        text = written['/etc/systemd/system/analisis-cve-parches.timer.d/atalaya.conf']
        self.assertIn('OnCalendar=\nOnCalendar=*-*-* 03:30', text)


class Shell(unittest.TestCase):
    def test_the_one_liner_script_checks_where_it_is(self):
        text = (ROOT / 'instalar.sh').read_text(encoding='utf-8')
        for part in ('set -euo pipefail', 'pct', 'EUID', '/opt/atalaya', 'atalaya.py'):
            self.assertIn(part, text)
        self.assertNotIn('\r', (ROOT / 'instalar.sh').read_bytes().decode())


if __name__ == '__main__':
    unittest.main()
