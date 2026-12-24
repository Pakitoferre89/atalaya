"""Pruebas de sandbox.py con un nodo simulado: nada toca un Proxmox de verdad."""
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


box = load('sandbox', root / 'sandbox.py')

CONF = ('arch: amd64\ncores: 2\nhostname: vaultwarden\nmemory: 2048\n'
        'net0: name=eth0,bridge=vmbr0,firewall=1,gw=192.168.1.1,hwaddr=BC:24:11:AA:BB:CC,'
        'ip=192.168.1.30/24,type=veth\nrootfs: local-lvm:vm-103-disk-0,size=8G\nswap: 1024\n')


class Node:
    """Anfitrión con un CT real (103) y los clones que se le pidan."""

    def __init__(self):
        self.log = []
        self.cts = {103: ('vaultwarden', CONF), 150: ('web', CONF)}
        self.free_kib = 200 * 1024 * 1024      # 200 GiB
        self.next_id = 190
        self.fail = None                       # palabra que hace fallar una orden dentro del CT
        self.states = []                       # salud tras cada llamada a health
        self.link = {}

    # --- anfitrión ---
    def pct(self, *args):
        self.log.append(('pct', *args))
        verb = args[0]
        if verb == 'config':
            return self.cts[int(args[1])][1]
        if verb == 'list':
            lines = ['VMID       Status     Lock         Name']
            lines += [f'{ct:<10} running                 {name}' for ct, (name, _) in self.cts.items()]
            return '\n'.join(lines) + '\n'
        if verb == 'clone':
            new = int(args[2])
            host = args[args.index('--hostname') + 1]
            note = args[args.index('--description') + 1]
            self.cts[new] = (host, CONF + f'description: {note}\nhostname: {host}\n')
        if verb == 'destroy':
            self.cts.pop(int(args[1]))
        if verb == 'set' and '--net0' in args:
            self.link[int(args[1])] = 'link_down=1' in args[args.index('--net0') + 1]
        return ''

    def host(self, *args):
        self.log.append(('host', *args))
        if args[:2] == ('pvesm', 'status'):
            return f'Name Type Status Total Used Available %\n{args[3]} lvmthin active 9 9 {self.free_kib} 5%\n'
        if args[:3] == ('pvesh', 'get', '/cluster/nextid'):
            self.next_id += 1
            return f'{self.next_id}\n'
        raise AssertionError(args)

    def snapshot(self, ct, name):
        self.log.append(('snapshot', ct, name))

    # --- dentro del CT ---
    def run(self, ct, *args, timeout=120, input=None):
        command = ' '.join(args)
        self.log.append(('orden', ct, command))
        if self.fail and self.fail in command:
            raise RuntimeError('salió con error')
        if 'ip -4 route' in command:
            return 'default via 192.168.1.1\n'
        return ''

    def health(self, ct):
        self.log.append(('health', ct))
        return self.states.pop(0) if self.states else (set(), {'web'}, {80})

    def kinds(self):
        return [row[0] for row in self.log]

    def verbs(self):
        return [row[1] for row in self.log if row[0] == 'pct']


def worse(before, after):
    return [f'ya no responde {name}' for name in sorted(before[1] - after[1])]


def sandbox(node, **options):
    return box.Sandbox(node, judge=worse, sleep=lambda s: None, clock=iter(range(0, 10 ** 6, 60)).__next__,
                       **options)


class Cycle(unittest.TestCase):
    def setUp(self):
        self.node = Node()
        self.box = sandbox(self.node)

    def probe(self, **plan):
        plan.setdefault('online', ['apt-get update'])
        return self.box.probe(103, plan)

    def clones(self):
        return [ct for ct, (name, _) in self.node.cts.items() if name.startswith('sandbox-')]

    def test_a_good_change_passes_and_leaves_nothing_behind(self):
        result = self.probe()
        self.assertEqual((result['ok'], result['tested']), (True, True))
        self.assertEqual(self.clones(), [])

    def test_the_clone_shares_the_disk_of_a_fresh_snapshot_and_has_its_mark(self):
        self.probe()
        clone = next(row for row in self.node.log if row[:2] == ('pct', 'clone'))
        self.assertEqual(clone[clone.index('--full') + 1], '0')      # copiarlo entero satura el disco
        self.assertEqual(clone[clone.index('--hostname') + 1], 'sandbox-103')
        self.assertRegex(clone[clone.index('--description') + 1], box.MARK + r' [0-9a-f]{16}$')
        snapshot = next(row for row in self.node.log if row[0] == 'snapshot')
        self.assertEqual(clone[clone.index('--snapname') + 1], snapshot[2])
        self.assertLess(self.node.log.index(snapshot), self.node.log.index(clone))

    def test_a_storage_that_cannot_share_is_copied_slowly_so_that_the_real_ones_do_not_notice(self):
        real = self.node.pct

        def old(*args):
            if args[0] == 'clone' and args[args.index('--full') + 1] == '0':
                self.node.log.append(('pct', *args))
                raise RuntimeError("pct clone: Linked clone feature for 'viejo:vm-103-disk-0' is not available")
            return real(*args)
        self.node.pct = old
        self.assertTrue(self.probe()['ok'])
        first, second = [row for row in self.node.log if row[:2] == ('pct', 'clone')]
        self.assertEqual(second[second.index('--full') + 1], '1')
        self.assertLessEqual(int(second[second.index('--bwlimit') + 1]), 8192)
        self.assertNotIn('--bwlimit', first)

    def test_any_other_clone_error_is_not_tried_again(self):
        real = self.node.pct

        def broken(*args):
            if args[0] == 'clone':
                self.node.log.append(('pct', *args))
                raise RuntimeError('pct clone: CT is locked (backup)')
            if args[0] == 'config' and int(args[1]) not in self.node.cts:
                raise RuntimeError('Configuration file does not exist')
            return real(*args)
        self.node.pct = broken
        self.assertFalse(self.probe()['tested'])
        self.assertEqual(self.node.verbs().count('clone'), 1)

    def test_an_order_that_runs_out_of_time_is_reported_and_leaves_nothing_behind(self):
        real = self.node.run

        def slow(ct, *args, **kwargs):
            if 'dhclient' in ' '.join(args):
                raise subprocess.TimeoutExpired(['pct', 'exec', str(ct), '--', *args], 60)
            return real(ct, *args, **kwargs)

        self.node.run = slow
        result = self.probe()                       # antes: la excepción rompía el ciclo entero
        self.assertEqual((result['ok'], result['tested']), (False, False))
        self.assertIn('más de 60 s', result['notes'][0])
        self.assertIn('dhclient', result['notes'][0])
        self.assertEqual(self.clones(), [])

    def test_it_is_born_without_network_and_without_the_agent_key(self):
        self.probe()
        first_net = next(row for row in self.node.log if row[:2] == ('pct', 'set') and '--net0' in row)
        start = next(row for row in self.node.log if row[:2] == ('pct', 'start'))
        self.assertIn('link_down=1', first_net[first_net.index('--net0') + 1])
        self.assertLess(self.node.log.index(first_net), self.node.log.index(start))
        orders = [row[2] for row in self.node.log if row[0] == 'orden']
        self.assertTrue(any('/etc/infra/key' in o and o.startswith('rm') for o in orders))

    def test_the_agent_without_its_key_does_not_fail_every_minute(self):
        """24/12: fallaba en el clon, y según el instante de la primera foto parecía que lo había roto el cambio."""
        self.probe()
        quiet = next(n for n, row in enumerate(self.node.log) if row[0] == 'orden' and 'infra-report.service.d' in row[2])
        self.assertIn('ConditionPathExists=/etc/infra/key', self.node.log[quiet][2])
        self.assertNotIn('infra-report.timer', self.node.log[quiet][2])      # el temporizador sigue en marcha: hay quien lo comprueba
        self.assertIn('reset-failed infra-report.service', self.node.log[quiet][2])
        self.assertLess(quiet, next(n for n, row in enumerate(self.node.log) if row[0] == 'health'))

    def test_it_never_keeps_the_real_address(self):
        self.probe()
        nets = [row[row.index('--net0') + 1] for row in self.node.log
                if row[:2] == ('pct', 'set') and '--net0' in row]
        for net in nets:
            self.assertNotIn('192.168.1.30', net)
            self.assertNotIn('gw=', net)

    def test_unplugged_it_has_an_address_that_goes_nowhere_so_that_network_services_start(self):
        self.probe(online=['true'])
        nets = [row[row.index('--net0') + 1] for row in self.node.log if row[:2] == ('pct', 'set') and '--net0' in row]
        self.assertEqual([('link_down=1' in net, 'ip=192.0.2.2/24' in net, 'ip=dhcp' in net) for net in nets],
                         [(True, True, False), (False, False, True), (True, True, False)])

    def test_the_network_is_up_only_while_downloading_and_things_run_after_it_closes(self):
        self.probe(online=['docker compose pull'], start=['docker compose up -d'])
        links = [(i, row) for i, row in enumerate(self.node.log)
                 if row[:2] == ('pct', 'set') and '--net0' in row]
        opened = [i for i, row in links if 'link_down=1' not in row[row.index('--net0') + 1]]
        closed = [i for i, row in links if 'link_down=1' in row[row.index('--net0') + 1]]
        pull = self.node.log.index(('orden', 191, 'sh -c docker compose pull'))
        up = self.node.log.index(('orden', 191, 'sh -c docker compose up -d'))
        self.assertEqual(len(opened), 1)
        self.assertLess(opened[0], pull)
        self.assertTrue(any(pull < c < up for c in closed))
        self.assertEqual(self.node.link[191], True)

    def test_what_runs_is_stopped_before_the_network_opens(self):
        self.probe(online=['docker compose pull'], services=['vaultwarden'])
        orders = [(i, row[2]) for i, row in enumerate(self.node.log) if row[0] == 'orden']
        opened = next(i for i, row in enumerate(self.node.log)
                      if row[:2] == ('pct', 'set') and '--net0' in row
                      and 'link_down=1' not in row[row.index('--net0') + 1])
        stops = [i for i, text in orders if 'docker stop' in text or 'systemctl stop vaultwarden' in text]
        self.assertEqual(len(stops), 2)
        self.assertTrue(all(i < opened for i in stops))

    def test_a_service_that_dies_is_a_failure(self):
        self.node.states = [(set(), {'web'}, {80}), (set(), set(), {80})]
        result = self.probe()
        self.assertEqual((result['ok'], result['tested']), (False, True))
        self.assertIn('ya no responde web', ' '.join(result['notes']))
        self.assertEqual(self.clones(), [])

    def test_the_own_check_decides_too(self):
        result = self.probe(check=lambda clone: [f'la web del {clone} no responde'])
        self.assertFalse(result['ok'])
        self.assertIn('no responde', result['notes'][0])

    def test_a_failing_command_is_a_failure_and_the_clone_still_goes_away(self):
        self.node.fail = 'docker compose pull'
        result = self.probe(online=['docker compose pull'])
        self.assertEqual((result['ok'], result['tested']), (False, True))
        self.assertEqual(self.clones(), [])
        self.assertEqual(self.node.link[191], True)        # y sin red

    def test_the_clone_gets_more_machine_when_asked(self):
        self.probe(resources=['--cores', '4', '--memory', '8192'])
        self.assertIn(('pct', 'set', '191', '--cores', '4', '--memory', '8192'), self.node.log)
        self.assertNotIn(('pct', 'set', '103', '--cores', '4', '--memory', '8192'), self.node.log)

    def test_the_real_ct_is_only_snapshotted_never_changed(self):
        self.probe(online=['x'], start=['y'])
        for row in self.node.log:
            if row[0] == 'orden':
                self.assertNotEqual(row[1], 103)
            if row[:2] in (('pct', 'set'), ('pct', 'stop'), ('pct', 'start'), ('pct', 'destroy')):
                self.assertNotEqual(row[2], '103')

    def test_a_clone_that_cannot_be_deleted_is_reported_not_hidden(self):
        original = self.node.pct

        def stubborn(*args):
            if args[0] == 'destroy':
                raise RuntimeError('ocupado')
            return original(*args)
        self.node.pct = stubborn
        result = self.probe()
        self.assertTrue(any('No se ha podido borrar el clon 191' in n for n in result['notes']))

    def test_the_time_it_took_is_reported(self):
        self.assertGreaterEqual(self.probe()['minutes'], 1)


class Room(unittest.TestCase):
    def test_without_space_it_does_not_clone_and_says_so(self):
        node = Node()
        node.free_kib = 9 * 1024 * 1024                # 9 GiB: no caben 8 × 1,2 + reserva
        result = sandbox(node).probe(103, dict(online=['x']))
        self.assertEqual((result['ok'], result['tested']), (False, False))
        self.assertIn('espacio', result['notes'][0])
        self.assertNotIn('clone', node.verbs())
        self.assertNotIn('snapshot', node.kinds())

    def test_the_size_is_read_in_any_unit(self):
        self.assertEqual(box.size_mb('rootfs: local:vm-1-disk-0,size=8G'), 8192)
        self.assertEqual(box.size_mb('rootfs: a:b,size=512M'), 512)
        self.assertEqual(box.size_mb('rootfs: a:b,size=2T'), 2 * 1024 * 1024)
        self.assertIsNone(box.size_mb('hostname: x'))

    def test_when_the_size_is_unknown_it_does_not_guess(self):
        node = Node()
        node.cts[103] = ('vaultwarden', 'hostname: vaultwarden\n')
        result = sandbox(node).probe(103, dict(online=['x']))
        self.assertFalse(result['tested'])
        self.assertNotIn('clone', node.verbs())


class Orphans(unittest.TestCase):
    def setUp(self):
        self.node = Node()
        self.box = sandbox(self.node)

    def leftover(self, ct=180, name='sandbox-103', note=box.MARK):
        self.node.cts[ct] = (name, f'hostname: {name}\ndescription: {note}\n' + CONF)

    def test_a_clone_left_by_a_crash_is_removed(self):
        self.leftover()
        self.assertEqual(self.box.sweep(), [180])
        self.assertNotIn(180, self.node.cts)

    def test_a_ct_that_only_has_the_name_is_not_touched(self):
        self.leftover(181, note='lo hice yo')
        self.assertEqual(self.box.sweep(), [])
        self.assertIn(181, self.node.cts)

    def test_a_ct_that_only_has_the_mark_is_not_touched(self):
        self.leftover(182, name='mi-web')
        self.assertEqual(self.box.sweep(), [])
        self.assertIn(182, self.node.cts)

    def test_real_cts_are_never_touched(self):
        self.box.sweep()
        self.assertEqual(sorted(self.node.cts), [103, 150])

    def test_a_probe_cleans_what_a_crash_left_before_starting(self):
        self.leftover()
        self.box.probe(103, dict(online=['x']))
        self.assertNotIn(180, self.node.cts)


class Settings(unittest.TestCase):
    def test_it_is_off_unless_the_config_turns_it_on(self):
        self.assertFalse(box.enabled({}))
        self.assertFalse(box.enabled({'sandbox': {'activo': False}}))
        self.assertTrue(box.enabled({'sandbox': {'activo': True}}))


if __name__ == '__main__':
    unittest.main()
