"""Backports: solo donde el fallo afecta de verdad, cerrados a esos paquetes, probados, con botón y con vuelta atrás."""
import json
import re
import shutil
import subprocess
import unittest
from unittest import mock

from test_ejecutor import Manos
from test_fuentes import ID, reader
from test_regresiones import Escenario, central
from test_sincronia import Sincro

import historial
from bot import consultas, ejecutor, fallos, retroportes, sistema
from bot.investigador import Casos

OLD = {'openssh-client': '1:10.0p1-7+deb13u4', 'openssh-server': '1:10.0p1-7+deb13u4'}
NEW = {name: '1:10.6p2-1~bpo13+1' for name in OLD}


class Ordenes(unittest.TestCase):
    def test_the_source_is_closed_to_everything_but_what_was_approved(self):
        text = retroportes.adding('trixie', 'openssh')
        self.assertIn('Package: *\\nPin: release n=trixie-backports\\nPin-Priority: -1', text)
        self.assertIn('Package: src:openssh\\nPin: release n=trixie-backports\\nPin-Priority: 500', text)
        self.assertIn('Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg', text)
        self.assertIn('--no-remove', retroportes.raising(OLD))
        self.assertIn('--only-upgrade', retroportes.raising(OLD))
        self.assertNotRegex(text + retroportes.raising(OLD), r'(?i)allow-unauthenticated|trusted|--force-yes')

    def test_nothing_strange_gets_into_an_order(self):
        for release, packages in (('trixie; id', 'openssh'), ('trixie', ''), ('trixie', 'a;id'), ('trixie', '$(id)')):
            with self.assertRaises(ValueError):
                retroportes.adding(release, packages)

    @unittest.skipUnless(shutil.which('sh'), 'hace falta un sh')
    def test_its_own_check_understands_how_each_version_writes_the_port(self):
        fake = 'sshd() { if [ "$1" = -T ]; then echo "%s"; echo "UsePAM yes"; fi; }; ssh-keyscan() { [ "$2" = 22 ] && echo "127.0.0.1 ssh-ed25519 AAAA"; }; timeout() { shift; "$@"; }; '
        for line, good in (('port 22', True), ('Port 22', True), ('port 2222', False), ('', False)):
            done = subprocess.run([shutil.which('sh'), '-c', fake.replace('ssh-keyscan()', 'keyscan()') % line + retroportes.PROOFS['openssh'].replace('ssh-keyscan', 'keyscan')], capture_output=True)
            self.assertEqual(done.returncode == 0, good, line)

    def test_what_could_leave_no_machine_to_go_back_with_is_out(self):
        for name in ('linux', 'glibc', 'systemd', 'mysql-8.4', 'postgresql-17', 'mariadb', 'apt', 'openssl'):
            self.assertTrue(retroportes.NEVER.match(name), name)
        self.assertFalse(retroportes.NEVER.match('openssh'))

    def test_a_change_of_debian_takes_the_source_away_first(self):
        text = sistema.raising('trixie', 'forky')
        self.assertLess(text.index('rm -f ' + retroportes.LIST), text.index('sed -i'))
        self.assertIn(retroportes.PINS, text)


class ConBoton(Manos):
    """El CT 112 con OpenSSH; «apt» de mentira cambia las versiones."""
    def setUp(self):
        super().setUp()
        self.have, self.files, self.orders, self.remove, self.broken = {}, set(), [], False, False
        self.publishes, inner = dict(NEW), central.Node.run

        def run(node, ct, *argv, **more):
            text = ' '.join(map(str, argv))
            here = self.have.setdefault(ct, dict(self.have.get(112, OLD)))
            if 'ssh-keyscan' in text or 'dpkg --audit' in text:
                if ct != 112 and self.broken and 'keyscan' in text:
                    raise RuntimeError('sshd: configuración no válida')
                return ''
            if 'dpkg-query' in text and 'Version' in text:
                return ''.join(f'{p}={v} installed\n' for p, v in here.items())
            if 'os-release' in text:
                return 'debian trixie'
            if 'apt-cache madison' in text:
                return ''.join(f' {p} | {v} | http://deb.debian.org\n' for p, v in OLD.items())
            if 'backports' in text and 'rm -f' not in text:
                self.orders.append((ct, 'repositorio'))
                self.files.add(ct)
                return ''
            if text.endswith(retroportes.REMOVING):
                self.files.discard(ct)
                return ''
            if '--only-upgrade' in text:
                self.orders.append((ct, 'simular' if 'apt-get -s' in text else 'subir'))
                if 'apt-get -s' in text:
                    return ''.join(f'Inst {p} {f"[{OLD[p]}] " if p in OLD else ""}({v} Debian Backports:stable-backports [amd64])\n' for p, v in self.publishes.items()) + ('Remv curl [1]\n' if self.remove else '')
                here.update(self.publishes)
                return ''
            if '--allow-downgrades' in text and 'apt-get -s' in text:
                return ''.join(f'Remv {n} [1]\n' for n in re.findall(r' (\S+)-(?= |$)', text.partition(' install ')[2])) + ('Remv curl [1]\n' if self.remove else '')
            if '--allow-downgrades' in text:
                self.orders.append((ct, 'bajar'))
                here.update(OLD)
                self.lowered = text
                for name in re.findall(r' (\S+)-(?= |$)', text.partition(' install ')[2]):
                    here.pop(name, None)
                return ''
            return inner(node, ct, *argv, **more)
        self.swap(central.Node, 'run', run)
        host = central.Node.host
        self.swap(central.Node, 'host', lambda node, *argv, **more: ('si' if retroportes_ge(argv[-2], argv[-1]) else 'no') if '--compare-versions' in ' '.join(argv)
                  else host(node, *argv, **more))
        self.enterContext(mock.patch.object(consultas.lector, 'Lector', lambda *_, **__: mock.Mock(read=reader())))
        self.swap(retroportes.fallos, 'load_inventory', lambda ct: {'Paquetes del CT': dict(Results=[dict(Packages=[dict(Name=p, SrcName='openssh', Version='1') for p in OLD])])})

    def flaw(self, said='afecta', level='verificado', cve=ID, now=None):
        self.decide('actualizar', 'openssh', name='cve|equipos|openssh')
        cases = Casos()
        cases.rows['cve|equipos|openssh']['hechos'] = dict(sistema=True)
        cases.rows['cve|equipos|openssh']['decision'].update(via='retroporte', aplica=[dict(ct=112, componente='Paquetes del CT', cve=cve, dictamen=said, nivel=level)],
                                                             vias=[dict(via='paquete', que='Actualizar', estado='no sirve', motivo='Debian no lo ha corregido', pruebas=[])])
        cases.save()
        book = fallos.records(112)
        book['Paquetes del CT|openssh-server|' + cve] = dict(
            componente='Paquetes del CT', paquete='openssh-server', cve=cve, estado='sin_correccion', prioridad='alta', corregida='—', versiones=[OLD['openssh-server']],
            tipo='debian', sistema=True, desde=1, visto=int(self.house.now), aplica=dict(dictamen=said, nivel=level) if now is None else now)
        historial.write_atomic(fallos.path(112, '-fichas'), json.dumps(dict(hora=1, fichas=book)))
        self.act()

    def card(self):
        return next((o for o in self.state.get('offers', {}).values() if o['kind'] == 'retroporte'), None)

    def press(self, label, containing=''):
        self.house.press(label, containing)
        self.bot.poll(self.house.now, wait=0)

    def install(self):
        self.flaw()
        self.press('Instalar el backport', 'backport')
        self.press('Confirmar', 'backport')
        return next(op for op in reversed(historial.Journal().operations(112)) if op.get('tipo') == 'retroporte')

    def test_an_old_decision_does_not_count_if_today_it_is_not_verified(self):
        self.flaw(now=dict(dictamen='afecta', nivel='documentado'))
        self.assertIsNone(self.card())

    def test_only_where_it_really_affects(self):
        for said, level in (('no afecta', 'verificado'), ('afecta', 'documentado'), ('afecta', 'probable'), ('afecta', 'contradictorio'), ('no se sabe', 'indeterminado')):
            self.flaw(said, level)
            self.assertIsNone(self.card())
            self.assertEqual(self.did('cve|equipos|openssh')['estado'], 'persona')
        self.assertEqual(self.orders, [])

    def test_the_card_says_why_what_was_ruled_out_and_waits_for_the_button(self):
        self.flaw()
        card = self.card()
        self.assertNotIn('at', card)                            # nunca se programa sola
        text = self.house.texts()[-1]
        for part in ('Por qué hace falta', ID, 'Qué se ha descartado', 'Debian no lo ha corregido', '1:10.6p2-1~bpo13+1', 'misma cobertura', 'Los backports siempre los apruebas tú'):
            self.assertIn(part, text)
        self.assertEqual(self.have[112], OLD)                   # en el de verdad no se ha tocado nada

    def test_a_backport_that_does_not_bring_the_fix_is_not_offered(self):
        self.publishes = {name: '1:10.5p1-1~bpo13+1' for name in OLD}
        self.flaw()
        self.assertIsNone(self.card())
        self.assertIn('no corrige los que le afectan', self.did('cve|equipos|openssh')['que'])

    def test_one_that_does_not_pass_its_own_check_in_the_clone_is_not_offered(self):
        self.broken = True
        self.flaw()
        self.assertIsNone(self.card())
        self.assertIn('no pasa su prueba', self.did('cve|equipos|openssh')['que'])

    def test_with_the_button_it_is_installed_checked_and_can_be_undone_keeping_the_data(self):
        op = self.install()
        self.assertEqual((op['resultado'], self.have[112]), ('hecho', NEW))
        self.assertIn(112, self.files)
        self.press('Volver atrás', 'backport')
        self.assertIn('Vuelve también el fallo', self.house.texts()[-1])
        self.press('Volver atrás', 'Qué vuelve')
        self.assertEqual(self.have[112], OLD)
        self.assertNotIn(112, self.files)

    def test_a_new_piece_that_the_same_source_brings_is_told_and_leaves_with_the_way_back(self):
        self.publishes['openssh-common'] = NEW['openssh-client']
        self.flaw()
        self.assertIn('openssh-common: no estaba → 1:10.6p2-1~bpo13+1', self.house.texts()[-1])
        self.press('Instalar el backport', 'backport')
        self.press('Confirmar', 'backport')
        self.assertEqual(self.have[112], self.publishes)
        self.press('Volver atrás', 'backport')
        self.assertIn('openssh-common', self.house.texts()[-1])
        self.press('Volver atrás', 'Qué vuelve')
        self.assertEqual(self.have[112], OLD)

    def test_a_piece_that_was_not_in_the_trial_stops_it(self):
        self.flaw()
        self.publishes['openssh-common'] = NEW['openssh-client']
        self.press('Instalar el backport', 'backport')
        self.press('Confirmar', 'backport')
        self.assertNotIn((112, 'subir'), self.orders)

    def test_the_way_back_never_takes_away_anything_else(self):
        self.install()
        self.remove = True
        self.press('Volver atrás', 'backport')
        self.press('Volver atrás', 'Qué vuelve')
        self.assertNotIn((112, 'bajar'), self.orders)

    def test_if_it_would_now_install_something_else_it_goes_back(self):
        self.flaw()
        self.publishes = {name: '1:10.7p1-1~bpo13+1' for name in OLD}
        self.press('Instalar el backport', 'backport')
        self.press('Confirmar', 'backport')
        self.assertNotIn((112, 'subir'), self.orders)
        self.assertIn('distinto de lo que se probó', ' '.join(self.house.texts()[-2:]))

    def test_if_it_had_to_remove_something_it_goes_back(self):
        self.flaw()
        self.remove = True
        self.press('Instalar el backport', 'backport')
        self.press('Confirmar', 'backport')
        self.assertNotIn((112, 'subir'), self.orders)


def retroportes_ge(have, wanted):
    number = lambda v: [int(x) for x in re.findall(r'\d+', v)]
    return number(have) >= number(wanted)


del Manos, Escenario, Sincro
if __name__ == '__main__':
    unittest.main()
