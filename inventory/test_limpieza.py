"""Quitar lo que nadie usa y tiene fallos sin corregir, sobre el Proxmox simulado."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_regresiones import DAY, FOUR, Escenario, central

import historial
from bot import limpieza
from simulador import Equipo


def finding(package, level='critica', fix='—', source=limpieza.OWN, cve='CVE-1'):
    return dict(fuente=source, cve=cve, paquete=package, version='1', corregida=fix, prioridad=level)


PLAIN = {'bind9-dnsutils': dict(needs=['bind9-libs']), 'bind9-libs': dict(needs=['liblmdb0', 'libxml2']),
         'liblmdb0': {}, 'libxml2': {}, 'vim-tiny': dict(needs=['vim-common']), 'vim-common': {}, 'openssh-server': {},
         'reportbug': {}}


class Usos(unittest.TestCase):
    """La búsqueda de usos, con un intérprete de verdad y un equipo de mentira."""
    SHELL = shutil.which('sh') or shutil.which('bash')

    def search(self, files, shares=''):
        if not self.SHELL:
            self.skipTest('sin intérprete de órdenes')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder, 'ct')
            for name, text in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text, newline='\n')
            tools = Path(folder, 'bin')
            tools.mkdir()
            stubs = {'dpkg': 'echo /usr/bin/herramienta', 'testparm': f'echo "   path = {shares}"', 'crontab': 'true', 'ps': 'true', 'docker': 'true'}
            for name, body in stubs.items():
                (tools / name).write_text(f'#!/bin/sh\n{body}\n', newline='\n')
                (tools / name).chmod(0o755)
            script = 'PATH="$(cd "$1" && pwd):$PATH"; R="$2"; shift 2\n' + limpieza.REFERENCES
            done = subprocess.run([self.SHELL, '-c', script, 'sh', tools.as_posix(), root.as_posix(), 'paquete'],
                                  capture_output=True, text=True, encoding='utf-8', timeout=60)
            self.assertEqual((done.returncode, done.stderr), (0, ''))
            return done.stdout.strip()

    def test_it_says_what_kind_of_thing_uses_it_and_never_a_path(self):
        for name, kind in (('opt/copia/copiar.sh', 'un programa instalado a mano'), ('etc/cron.d/copia', 'una tarea programada'),
                           ('etc/systemd/system/copia.service', 'un servicio'), ('home/ana/tarea.py', 'un script')):
            with self.subTest(name=name):
                self.assertEqual(self.search({name: 'herramienta -x\n'}), f'paquete\t{kind}')

    def test_documents_photos_backups_and_shares_are_not_read(self):
        for name in ('home/ana/apuntes.txt', 'home/ana/esquema.mup', 'opt/app/cabecera.h', 'home/ana/Documentos/guion.sh',
                     'srv/fotos/etiqueta.py', 'opt/respaldo-npm/viejo.sh', 'root/backups/viejo.sh', 'srv/comun/guion.sh'):
            with self.subTest(name=name):
                self.assertEqual(self.search({name: 'herramienta -x\n'}, shares='/srv/comun'), '')


class Limpieza(Escenario):
    def setUp(self):
        super().setUp()
        self.put(112, PLAIN, finding('liblmdb0 (+1)'), finding('libxml2', 'alta'), finding('openssh-server'))
        self.analyzed = []
        patcher = mock.patch.object(central, 'analyze', lambda node, ct: self.analyzed.append(ct))
        patcher.start()
        self.addCleanup(patcher.stop)

    def put(self, ct, packages, *findings):
        machine = self.house.cts[ct]
        machine.inside['packages'] = {name: dict(p) for name, p in packages.items()}
        machine['files'][central.FINDINGS] = json.dumps(list(findings))

    def look(self):
        self.bot.new_spares(self.house.now)
        return {o['target']: o for o in self.state.get('offers', {}).values() if o['kind'] == 'sobra'}

    def packages(self, ct=112):
        return set(self.house.cts[ct]['packages'])

    def results(self, ct=112):
        return [op.get('resultado') for op in historial.Journal().operations(ct) if op['tipo'] == 'sobra']


class Compiladores(Limpieza):
    PACKAGES = {'linux-libc-dev': {}, 'libc6-dev': dict(needs=['linux-libc-dev']), 'g++': dict(needs=['libc6-dev'], auto=True),
                'build-essential': dict(needs=['g++']), 'libpq5': {}, 'openssh-server': {}}

    def setUp(self):
        super().setUp()
        self.put(112, self.PACKAGES, finding('linux-libc-dev', 'alta'))
        self.house.cts[112].inside['containers'] = {}
        patcher = mock.patch.dict(limpieza.APPS, clave=dict(ct=112, title='x', update=limpieza.COMMUNITY))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_compilers_only_the_updater_uses_are_removed_and_noted(self):
        offer = self.look()['112']
        self.assertIn('Se vuelven a poner solos', self.text())
        self.assertEqual(self.packages(), set(self.PACKAGES))
        self.bot.execute(offer, self.house.now)
        self.assertEqual((self.results(), self.packages()), (['hecho'], {'libpq5', 'openssh-server'}))
        self.assertEqual(self.house.cts[112].inside['noted'], ['build-essential', 'libc6-dev', 'linux-libc-dev'])

    def test_every_header_package_counts_as_part_of_the_compilers(self):
        """Los que arrastra de verdad un contenedor de Community Scripts; uno sin reconocer los dejaba a todos."""
        real = ('build-essential g++ g++-14 g++-x86-64-linux-gnu g++-14-x86-64-linux-gnu libstdc++-14-dev python3-dev '
                'python3.13-dev libpython3-dev libpython3.13-dev zlib1g-dev libexpat1-dev libpcre2-dev libc6-dev linux-libc-dev')
        self.assertEqual([p for p in real.split() if not limpieza.COMPILER.match(p)], [])
        for kept in ('python3', 'libc6', 'zlib1g', 'openssl', 'nodejs', 'udev', 'libudev1'):
            self.assertFalse(limpieza.COMPILER.match(kept), kept)

    def test_the_clone_proves_they_can_be_put_back(self):
        self.look()
        orders = [' '.join(o) for o in self.house.orders]
        back = next(n for n, line in enumerate(orders) if limpieza.BACK in line)
        self.assertLess(back, max(n for n, line in enumerate(orders) if ' purge -y' in line))

    def test_the_updater_puts_them_back_before_working(self):
        self.assertTrue(limpieza.COMMUNITY.startswith(limpieza.BACK))

    def test_if_something_that_is_not_a_compiler_goes_too_they_stay(self):
        self.put(112, dict(self.PACKAGES, servicio=dict(needs=['libc6-dev'])), finding('linux-libc-dev', 'alta'))
        self.assertEqual(self.look(), {})

    def test_where_nobody_updates_that_way_they_stay(self):
        limpieza.APPS['clave']['update'] = 'otra cosa'
        self.assertEqual(self.look(), {})


class Elegir(Limpieza):
    def test_it_takes_only_what_has_flaws_and_nobody_needs(self):
        asked = self.look()['112']['pin'].partition(' #')[0].split()
        self.assertEqual(asked, ['liblmdb0', 'libxml2'])       # vim y reportbug no tienen fallos
        card = self.text()
        self.assertIn('bind9-dnsutils, bind9-libs, liblmdb0, libxml2', card)
        self.assertIn('Quita 1 fallos críticos y 1 altos', card)
        self.assertEqual(self.packages(), set(PLAIN))          # todavía no se ha tocado

    def test_it_never_drags_anything_else(self):
        self.put(112, dict(PLAIN, samba=dict(needs=['liblmdb0'])), finding('liblmdb0'), finding('libxml2', 'alta'))
        asked = self.look()['112']['pin'].partition(' #')[0].split()
        self.assertNotIn('liblmdb0', asked)
        self.assertIn('libxml2', asked)

    def test_apt_is_asked_once_when_nothing_else_is_dragged(self):
        self.look()
        asked = [o for o in self.house.orders if o[:3] == ['pct', 'exec', '112'] and '-s' in o and 'purge' in o]
        self.assertEqual(len(asked), 1)

    def test_with_a_patch_published_it_is_not_removed(self):
        self.put(112, PLAIN, finding('liblmdb0', fix='2'), finding('libxml2', 'media'),
                 finding('vim-common', source='Trivy / web-1'))
        self.assertEqual(self.look(), {})

    def test_an_excluded_or_blocked_machine_is_left_alone(self):
        self.bot.policy.block(112, 'mirar')
        self.assertEqual(self.look(), {})

    def test_it_is_offered_once(self):
        self.look()
        before = len(self.house.messages)
        self.look()
        self.assertEqual(len(self.house.messages), before)


class Restos(Limpieza):
    """Lo que se quedó de la versión anterior de Debian: figura con corrección, pero ningún parche se la va a poner."""
    OLD = {'libperl5.36': dict(needs=['perl-modules-5.36'], old=True), 'perl-modules-5.36': dict(old=True), 'perl': {}, 'openssh-server': {}}

    def test_they_are_removed_at_their_time(self):
        self.put(112, self.OLD, finding('libperl5.36', 'alta', '5.40'), finding('perl-modules-5.36', 'media', '5.40'), finding('perl', 'alta', '5.41'))
        offer = self.look()['112']
        self.assertIn('versión anterior de Debian', offer['text'])
        self.bot_until(FOUR + 7200)
        self.assertEqual(self.packages(), {'perl', 'openssh-server'})
        self.assertEqual(self.results(), ['hecho'])

    def test_what_apt_already_says_nobody_needs_does_not_stop_it(self):
        self.put(112, {**self.OLD, 'libuv1t64': dict(auto=True)}, finding('libperl5.36', 'alta', '5.40'))
        self.assertIn('libuv1t64', self.look()['112']['text'])

    def test_but_what_only_the_leftover_was_using_does(self):
        self.put(112, {**self.OLD, 'libperl5.36': dict(needs=['libnew'], old=True), 'libnew': dict(auto=True)}, finding('libperl5.36', 'alta', '5.40'))
        self.assertEqual(self.look(), {})

    def test_what_something_current_needs_stays(self):
        self.put(112, {**self.OLD, 'web': dict(needs=['libperl5.36'])}, finding('libperl5.36', 'alta', '5.40'))
        self.assertEqual(self.look(), {})

    def test_without_the_lists_of_debian_nothing_is_a_leftover(self):
        everything = {name: dict(p, old=True) for name, p in {**self.OLD, 'dpkg': {}, 'bash': {}}.items()}
        self.put(112, everything, finding('libperl5.36', 'alta', '5.40'))
        self.assertEqual(self.look(), {})

    def test_with_only_minor_flaws_it_is_not_worth_it(self):
        self.put(112, self.OLD, finding('libperl5.36', 'media', '5.40'))
        self.assertEqual(self.look(), {})


class Lenguajes(Limpieza):
    TOOLKIT = {'golang-go': dict(needs=['golang-1.24-go']), 'golang-1.24-go': dict(auto=True), 'npm': dict(needs=['node-tar']),
               'node-tar': dict(auto=True), 'nodejs': {}, 'cargo': dict(needs=['libgit2']), 'libgit2': dict(auto=True), 'git': {}}

    def setUp(self):
        super().setUp()
        self.house.cts[115] = Equipo(limpieza.AGENTS)
        self.house.cts[115]['files'].update({'/usr/local/bin/node': 'x', limpieza.USED: '["node", "python"]'})
        self.put(115, self.TOOLKIT, finding('golang-1.24-go (+1)'), finding('node-tar', 'alta'))

    def test_languages_no_repository_uses_go_away_with_what_they_brought(self):
        self.look()
        self.bot_until(FOUR + 7200)
        self.assertEqual(self.packages(115), {'git'})
        self.assertEqual(self.results(115), ['hecho'])

    def test_a_library_only_they_used_goes_with_them(self):
        self.put(115, dict(self.TOOLKIT, libxml2={}, **{'php-cli': dict(needs=['libxml2'])}), finding('libxml2'))
        self.assertIn('libxml2 ', self.look()['115']['pin'])

    def test_what_a_repository_uses_stays(self):
        self.house.cts[115]['files'][limpieza.USED] = '["node", "go"]'
        self.assertNotIn('golang-go', self.look()['115']['pin'])

    def test_without_knowing_what_they_use_nothing_is_removed(self):
        for text in (None, 'null', '{"go": 1}'):
            with self.subTest(text):
                self.house.cts[115]['files'].pop(limpieza.USED, None)
                if text:
                    self.house.cts[115]['files'][limpieza.USED] = text
                self.assertNotIn('115', self.look())

    def test_the_only_node_there_is_stays(self):
        del self.house.cts[115]['files']['/usr/local/bin/node']
        self.assertNotIn('npm', self.look()['115']['pin'])

    def test_if_it_would_take_something_protected_or_installed_by_hand_it_does_not(self):
        for name in ('docker-ce', 'mi-programa'):
            with self.subTest(name):
                self.put(115, dict(self.TOOLKIT, **{name: dict(needs=['golang-1.24-go'])}), finding('golang-1.24-go'))
                self.assertNotIn('115', self.look())


class Quitar(Limpieza):
    def night(self):
        self.look()
        self.bot_until(FOUR + 7200)

    def test_it_is_done_alone_at_its_time(self):
        self.look()
        self.bot_until(FOUR)
        self.assertIn('liblmdb0', self.packages())
        self.bot_until(FOUR + 7200)
        self.assertEqual(self.packages(), {'openssh-server', 'vim-tiny', 'vim-common', 'reportbug'})
        self.assertEqual(self.results(), ['hecho'])
        self.assertIn(112, self.analyzed)
        self.assertEqual(self.house.faults, [])

    def test_if_something_stops_working_it_comes_back(self):
        self.look()
        self.house.bad[('sin', 'libxml2')] = 'servicio'
        self.bot_until(FOUR + 7200)
        self.assertIn('libxml2', self.packages())
        self.assertEqual(self.results(), ['deshecho'])

    def test_if_the_clone_fails_it_is_not_scheduled(self):
        self.house.bad[('sin', 'libxml2')] = 'servicio'
        self.assertEqual(self.look(), {})
        self.assertEqual(self.packages(), set(PLAIN))

    def test_if_it_would_now_remove_something_else_it_is_not_applied(self):
        self.look()
        self.house.cts[112].inside['packages']['samba'] = dict(needs=['libxml2'])
        self.bot_until(FOUR + 1800)
        self.assertIn('samba', self.packages())
        self.assertIn('libxml2', self.packages())

    def test_what_did_not_fit_in_its_time_says_so_with_its_name(self):
        self.put(100, PLAIN, finding('libxml2'))
        self.look()

        def slow(argv):
            if 'purge' in ' '.join(argv) and '-s' not in argv:
                self.house.trap, self.house.now = None, self.house.now + 3 * 3600
        self.house.trap = slow
        self.bot_until(FOUR + 5 * 3600)
        late = next(t for t in self.house.texts() if 'no se ha aplicado hoy' in t)
        self.assertIn('Quitar lo que sobra · adguard', late)          # archivos no lleva nada tuyo: va antes
        self.assertIn('No ha dado tiempo', late)

    def test_a_no_stops_it(self):
        self.look()
        self.house.press('No aplicar', 'sobran')
        self.bot_until(FOUR + 7200)
        self.assertEqual(self.packages(), set(PLAIN))

    def test_once_done_there_is_nothing_left_to_offer(self):
        self.night()
        self.put(112, {n: PLAIN[n] for n in self.packages()}, finding('openssh-server'))
        self.house.now += DAY
        self.assertEqual(self.look(), {})


if __name__ == '__main__':
    unittest.main()
