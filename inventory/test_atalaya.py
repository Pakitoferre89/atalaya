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
        self.logged = []

    def __call__(self, *command, capture=False, check=True, **options):
        self.commands.append(list(command))
        line = ' '.join(command)
        if options.get('stdout'):
            self.logged.append(line)
            options['stdout'].write(f'salida de {line}\n')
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
        patch = mock.patch.dict(os.environ, {'ATALAYA_CONFIG': str(self.folder / 'config.json'),
                                             'ATALAYA_LOG': str(self.folder / 'atalaya.log')})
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
            self.assertRegex(line, r'^(pct list|pct exec \d+ -- (hostname|ip -4 route get|test|sh -c .?command))')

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


class Guiding(Base):
    def test_the_expected_container_comes_first_whatever_its_capitals(self):
        shown = []
        app = self.app('110')
        self.host.answers = {'pct list': 'VMID Status Lock Name\n100 running   dns\n'
                                         '110 running   Monitoring\n'}
        app.screen.menu = lambda title, text, items: shown.extend(items) or '110'
        app.pick_container('¿Cuál?', 'monitoring')
        self.assertEqual(shown[0], ('110', 'Monitoring'))

    def test_the_console_does_not_ask_for_a_template_new_installs_lack(self):
        source = (ROOT / 'v7/root/opt/monitor-compose/consola.py').read_text(encoding='utf-8')
        self.assertIn('/opt/atalaya/v7/root/opt/monitor-compose/nodo.py', source)
        self.assertNotIn('debian-grafana', source)


class Summary(Base):
    def test_the_adoption_summary_fits_the_window(self):
        (self.folder / 'aprobaciones.py').write_text(INSTALLED, encoding='utf-8')
        app = self.app('205', '', '0', False)
        shown = []
        app.screen.yes = lambda text: shown.append(text) and False
        app.adopt(self.folder / 'aprobaciones.py')
        lines = shown[0].splitlines()
        self.assertLessEqual(len(lines), 14)
        self.assertTrue(all(len(line) <= 74 for line in lines), lines)
        for part in ('205', '10.0.0.5', 'No se cambian solos', 'Proyectos'):
            self.assertIn(part, shown[0])


class Scanner(Base):
    def install(self, missing):
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS))
        self.host.fail = ('trivy --version',) if missing else ()
        self.app().install_cve()
        return self.host.lines()

    def test_the_scanner_is_installed_in_monitoring_before_scheduling(self):
        lines = self.install(missing=True)
        added = next(i for i, l in enumerate(lines) if 'apt-get install -y trivy' in l)
        self.assertIn('pct exec 110', lines[added])
        self.assertIn('signed-by=/usr/share/keyrings/trivy.gpg', lines[added])
        planned = next(i for i, l in enumerate(lines) if l.endswith('programar'))
        self.assertLess(added, planned)

    def test_an_existing_scanner_is_left_alone(self):
        self.assertFalse(any('apt-get' in l for l in self.install(missing=False)))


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
                             'pveam available': 'system debian-13-standard_13.1-1_amd64.tar.zst amd64\nsystem debian-13-standard_13.1-1_arm64.tar.zst arm64\n'}
        app = self.app(['telegram', 'agentes'], 'avanzada',           # casillas y modo
                       '210', 'monitoring', 'local-lvm', 'vmbr0', 'dhcp',
                       '211', 'agentes', 'local-lvm', 'vmbr0', 'dhcp',
                       True, False)                                   # confirmar; compiladores
        app.install()
        lines = self.host.lines()
        first = lambda part: next(i for i, line in enumerate(lines) if part in line)
        self.assertFalse([line for line in lines if 'arm64' in line])       # Proxmox lista también la de otra arquitectura
        self.assertLess(first('pct create 210'), first('bash /opt/monitor-compose/install.sh'))
        self.assertLess(first('install.sh'), first('monitoring-71.py instalar 210'))
        self.assertLess(first('grafana-seguridad.py instalar'), first('grafana-elite.py instalar'))
        self.assertLess(first('grafana-elite.py instalar'), first('telegram-elite.py instalar'))
        self.assertLess(first('pct create 211'), first('propuesta.py instalar'))
        self.assertFalse(any('aprobaciones.py instalar' in line for line in lines))
        cfg = self.config()
        self.assertEqual((cfg['monitoring_ct'], cfg['monitoring_ip']), (210, '10.0.0.9'))
        self.assertEqual(cfg['piezas'], ['base', 'telegram', 'agentes'])

    def test_the_address_is_the_one_it_goes_out_with(self):
        """Con Docker dentro hay varias, y la de un puente interno puede salir la primera."""
        inner = '172.' '18.0.1'
        self.host.answers['hostname -I'] = f'{inner} 10.0.0.5\n'
        self.host.answers['route get'] = f'1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0\n'
        self.assertEqual(self.app().address(205), '10.0.0.5')
        self.host.answers['route get'] = ''             # sin salida a Internet se mira como antes
        self.host.answers['hostname -I'] = '10.0.0.7\n'
        self.assertEqual(self.app().address(205), '10.0.0.7')

    def test_a_number_already_in_use_is_never_reused(self):
        app = self.app([], 'avanzada', '100', 'monitoring', 'local-lvm', 'vmbr0', 'dhcp', True)
        with self.assertRaises(SystemExit):
            app.install()
        self.assertFalse(any('pct create' in line for line in self.host.lines()))

    def test_saying_no_at_the_end_touches_nothing(self):
        app = self.app([], 'avanzada', '210', 'monitoring', 'local-lvm', 'vmbr0', 'dhcp', False)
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


class Quick(Base):
    def setUp(self):
        super().setUp()
        self.host.answers = {'pct list': CTS, 'hostname -I': '10.0.0.9\n',
                             'pvesh get /cluster/nextid': '206\n',
                             'pvesm status': 'Name Type Status\nlocal-zfs zfspool active\n',
                             'pveam available': 'system debian-13-standard_13.1-1_amd64.tar.zst\n'}

    def created(self, number):
        line = next(l for l in self.host.lines() if f'pct create {number}' in l)
        return line.split(' ')

    def option(self, words, name):
        return words[words.index(name) + 1]

    def test_the_compilers_are_installed_only_if_asked(self):
        self.app(['agentes'], 'rapida', True, True).install()
        self.assertTrue(any('propuesta.py lenguajes' in l for l in self.host.lines()))

    def test_declining_the_compilers_installs_none(self):
        self.app(['agentes'], 'rapida', True, False).install()
        self.assertFalse(any('lenguajes' in l for l in self.host.lines()))

    def test_it_only_asks_to_confirm_and_takes_free_numbers(self):
        app = self.app(['agentes'], 'rapida', True, False)
        app.install()
        first, second = self.created(207), self.created(208)     # 206 ya está en uso
        self.assertEqual(self.option(first, '--rootfs'), 'local-zfs:32')
        self.assertEqual(self.option(second, '--memory'), '4096')
        self.assertIn('ip=dhcp', self.option(first, '--net0'))

    def test_variables_in_front_of_the_command_are_obeyed(self):
        with mock.patch.dict(os.environ, {'var_ctid': '310', 'var_ram': '8192', 'var_cpu': '6',
                                          'var_disk': '64', 'var_ip': '10.0.0.30/24',
                                          'var_gateway': '10.0.0.1', 'var_agentes_ram': '2048'}):
            app = self.app(['agentes'], 'rapida', True, False)
            app.install()
        first, second = self.created(310), self.created(207)
        self.assertEqual((self.option(first, '--memory'), self.option(first, '--cores'),
                          self.option(first, '--rootfs')), ('8192', '6', 'local-zfs:64'))
        self.assertIn('ip=10.0.0.30/24,gw=10.0.0.1', self.option(first, '--net0'))
        self.assertEqual(self.option(second, '--memory'), '2048')

    def test_a_wrong_variable_creates_nothing(self):
        for values in ({'var_ram': 'mucha'}, {'var_ctid': '100'}, {'var_ip': '10.0.0.3/24'}):
            with mock.patch.dict(os.environ, values), self.assertRaises(SystemExit):
                self.app([], 'rapida', True).install()
        self.assertFalse(any('pct create' in l for l in self.host.lines()))

    def test_long_output_goes_to_the_log_but_questions_stay_on_screen(self):
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS))
        app = self.app(['telegram'], 'rapida', True)
        app.install()
        self.assertTrue(any('install.sh' in l for l in self.host.logged))
        self.assertFalse(any('telegram-elite.py' in l for l in self.host.logged))
        self.assertIn('install.sh', (self.folder / 'atalaya.log').read_text(encoding='utf-8'))

    def test_a_failed_step_shows_the_end_of_its_log(self):
        self.host.fail = ('install.sh',)
        app = self.app([], 'rapida', True)
        with mock.patch('builtins.print') as printed, self.assertRaises(subprocess.CalledProcessError):
            app.install()
        shown = ' '.join(str(c.args[0]) for c in printed.call_args_list if c.args)
        for part in ('✖', 'salida de', 'atalaya.log'):
            self.assertIn(part, shown)


class Removing(Base):
    def test_removing_a_piece_uses_its_own_way_back(self):
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS, piezas=['base', 'telegram']))
        app = self.app(True)
        app.remove('telegram')
        self.assertTrue(any('telegram-elite.py revertir' in l for l in self.host.lines()))
        self.assertEqual(self.config()['piezas'], ['base'])
        self.assertFalse(any('destroy' in l for l in self.host.lines()))


class Busy(Base):
    """Reiniciar el bot a mitad de un cambio dejaría ese equipo a medias."""

    def setUp(self):
        super().setUp()
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS, piezas=['botones']))
        (self.folder / 'aprobaciones.service').write_text('')
        patch = mock.patch.object(atalaya, 'UNITS', self.folder)
        patch.start()
        self.addCleanup(patch.stop)

    def restarts(self):
        return [line for line in self.host.lines() if 'restart aprobaciones' in line]

    def test_updating_waits_until_the_change_ends(self):
        self.host.fail = ('aprobaciones.py ocupado',)
        with self.assertRaisesRegex(SystemExit, 'cambiando un equipo'):
            self.app().update()
        self.assertEqual(self.restarts(), [])
        self.assertFalse(any('grafana' in line for line in self.host.lines()))    # ni a medias

    def test_a_setting_is_kept_even_if_the_bot_cannot_restart_now(self):
        self.host.fail = ('aprobaciones.py ocupado',)
        with self.assertRaisesRegex(SystemExit, 'guardado'):
            self.app('usuario/q', '109', '/opt/q', 'q', '1500', '', False).add_project()
        self.assertIn('q', self.config()['despliegues'])
        self.assertEqual(self.restarts(), [])

    def test_with_nothing_going_on_it_restarts(self):
        self.app().update()
        self.assertEqual(len(self.restarts()), 1)

    def test_the_guardian_watches_the_new_version(self):
        self.app().update()
        lines = [line for line in self.host.lines() if 'restart aprobaciones' in line or 'guardian.py' in line]
        self.assertEqual([line.split()[-1] for line in lines[:2]], ['aprobaciones.service', 'instalar'])
        self.assertIn('vigilar actualizacion', lines[2])
        text = (ROOT / 'instalar.sh').read_text(encoding='utf-8')
        self.assertLess(text.index('guardar'), text.index('cp -a'))         # antes de pisar lo que hay


class Settings(Base):
    def setUp(self):
        super().setUp()
        atalaya.ajustes.save(dict(atalaya.ajustes.DEFAULTS, piezas=['botones']))

    def test_a_project_to_deploy_is_added_from_the_menu(self):
        app = self.app('usuario/tienda', '102', '/root/tienda', 'app', '3000', '', True)
        app.add_project()
        self.assertEqual(self.config()['despliegues']['tienda'], dict(
            ct=102, repo='usuario/tienda', folder='/root/tienda', service='app', space=3000,
            market=True))
        self.assertIn(['systemctl', 'try-restart', 'aprobaciones.service'], self.host.commands)

    def test_the_address_to_check_is_kept(self):
        self.app('usuario/q', '109', '/opt/q', 'q', '1500', 'http://127.0.0.1:8080/', False) \
            .add_project()
        self.assertEqual(self.config()['despliegues']['q']['url'], 'http://127.0.0.1:8080/')

    def test_a_folder_owned_by_someone_else_is_noticed(self):
        self.host.answers['stat -c %U'] = 'ana\n'
        app = self.app('usuario/q', '109', '/home/ana/q', 'q', '1500', '', False)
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


class OwnFiles(Base):
    """Lo que sale del repositorio y vive dentro de Monitoring también se actualiza."""

    GUARD = '/opt/monitor-compose/guard-v4/guard.py'

    def sync(self, *missing):
        sent = {}

        def host(*command, **options):
            if command[:2] == ('pct', 'push'):
                sent[command[4]] = Path(command[3]).read_text(encoding='utf-8')
            return self.host(*command, **options)

        self.host.fail = tuple(f'test -f {path}' for path in missing)
        atalaya.Atalaya(host, Screen()).sync_monitoring()
        return sent

    def test_the_repository_versions_are_pushed_to_monitoring(self):
        sent = self.sync(self.GUARD + '.sin-ip')
        self.assertIn('n>=150', sent[self.GUARD])
        self.assertIn('nodo.py', sent['/opt/monitor-compose/consola.py'])
        self.assertNotIn(self.GUARD + '.sin-ip', sent)

    def test_with_cloudflare_the_patch_is_kept_and_its_copy_renewed(self):
        sent = self.sync()
        self.assertIn('pais_cf=', sent[self.GUARD])
        self.assertIn('n>=150', sent[self.GUARD])
        self.assertNotIn('pais_cf=', sent[self.GUARD + '.sin-ip'])

    def test_a_file_that_is_not_there_is_left_alone(self):
        self.assertNotIn(self.GUARD, self.sync(self.GUARD, self.GUARD + '.sin-ip'))


if __name__ == '__main__':
    unittest.main()
