"""La comprobación semanal de las copias: leerlas, restaurarlas en un clon y contarlo.

Los datos son inventados. El motor de base de datos se simula; el resto es el código de verdad.
"""
import datetime
import functools
import gzip
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_regresiones import DAY, FOUR, Escenario, app, box, central

import historial
import politicas
import verificacion
from bot import copias
from simulador import Corte, Equipo, contenedor

SUNDAY = int(datetime.datetime(2026, 12, 27, 9, 0).timestamp())

POSTGRES = rb'''--
-- PostgreSQL database cluster dump
--
\restrict abc
SET default_transaction_read_only = off;
CREATE ROLE tienda;
\unrestrict abc
\connect template1
-- Dumped from database version 16.15
CREATE DATABASE tienda WITH TEMPLATE = template0;
\connect tienda
CREATE TABLE public.clientes (id integer, nombre text);
CREATE TABLE public."Con Espacios" (id integer);
CREATE TABLE public.vacia (id integer);
COPY public.clientes (id, nombre) FROM stdin;
1	Ana
2	COPY public.trampa (id) FROM stdin;
3	\\.
\.
COPY public."Con Espacios" (id) FROM stdin;
7
\.
COPY public.vacia (id) FROM stdin;
\.
--
-- PostgreSQL database cluster dump complete
--

'''
MYSQL = rb'''-- MySQL dump 10.13  Distrib 8.0.46, for Linux (x86_64)
-- Server version	8.0.46
CREATE DATABASE /*!32312 IF NOT EXISTS*/ `mysql`;
USE `mysql`;
CREATE TABLE `user` (
INSERT INTO `user` VALUES ('root','x');
USE `club`;
CREATE TABLE IF NOT EXISTS `rara` (
CREATE TABLE `reservas` (
  `id` int NOT NULL
);
INSERT INTO `reservas` VALUES (1,'pista (1),(2)','it\'s'),(2,'a''),(b',NULL),(3,'\\',_binary 'x');
INSERT INTO `reservas` (`id`, `b`) VALUES (4,'),('),(5,'');
CREATE TABLE `vacia` (
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-12-27  3:00:10
'''


def packed(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(gzip.compress(data))
    return str(path)


def fnv(data):
    value = 0xcbf29ce484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return value


def bolt(keys=3, size=4096, inline=False):
    """Una base BoltDB pequeña: raíz, un cajón «datos» y sus claves."""
    def leaf(number, items, flags=2):
        head = struct.pack('<QHHI', number, flags, len(items), 0)
        table, body, start = b'', b'', 16 + 16 * len(items)
        for n, (kind, key, value) in enumerate(items):
            at = 16 + 16 * n
            table += struct.pack('<IIII', kind, start + len(body) - at, len(key), len(value))
            body += key + value
        return head + table + body

    def meta(number, tx):
        fields = struct.pack('<IIIIQQQQQ', 0xED0CDAED, 2, size, 0, 3, 0, 2, 5, tx)
        return struct.pack('<QHHI', number, 4, 0, 0) + fields + struct.pack('<Q', fnv(fields))

    data = [(0, b'k%d' % n, b'valor') for n in range(keys)]
    bucket = struct.pack('<QQ', 0, 0) + leaf(0, data) if inline else struct.pack('<QQ', 4, 0)
    pages = [meta(0, 8), meta(1, 9), struct.pack('<QHHI', 2, 16, 0, 0), leaf(3, [(1, b'datos', bucket)]),
             leaf(4, data)]
    return b''.join(page.ljust(size, b'\0') for page in pages)


@functools.lru_cache(maxsize=None)
def sqlite(rows=5):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'a.db')
        base = sqlite3.connect(path)
        base.execute('create table "mis datos" (id integer, texto text)')
        base.executemany('insert into "mis datos" values (?, ?)', [(n, 'x' * 500) for n in range(rows)])
        base.commit()
        base.close()
        return Path(path).read_bytes()


@functools.lru_cache(maxsize=None)         # abrir otro Python en cada vuelta es lento en Windows
def check(kind, data):
    done = subprocess.run([sys.executable, '-c', verificacion.CHECK, kind], input=data, capture_output=True)
    assert not done.returncode, done.stderr.decode()
    return json.loads(done.stdout)


class LeerUnaCopia(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'a.sql.gz'

    def read(self, data):
        return verificacion.read_dump(packed(self.path, data))

    def test_postgres(self):
        dump = self.read(POSTGRES)
        self.assertEqual((dump.version, dump.complete), ('16.15', True))
        self.assertEqual([(t, n) for _, t, n in dump.tables],
                         [(b'public.clientes', 3), (b'public."Con Espacios"', 1), (b'public.vacia', 0)])
        self.assertEqual({w for w, _, _ in dump.tables}, {b'\\connect tienda'})

    def test_mysql_counts_rows_and_not_what_is_written_inside_them(self):
        dump = self.read(MYSQL)
        self.assertEqual((dump.version, dump.complete), ('8.0.46', True))
        self.assertEqual(dump.tables, [(b'club', b'reservas', 5), (b'club', b'vacia', 0)])

    def test_a_dump_cut_short_is_not_complete(self):
        for data in (POSTGRES, MYSQL):
            self.assertFalse(self.read(data[:len(data) // 2]).complete)

    def test_a_cut_file_is_damage(self):
        packed(self.path, POSTGRES * 50)
        self.path.write_bytes(self.path.read_bytes()[:-20])
        with self.assertRaises(verificacion.DAMAGED):
            verificacion.read_dump(self.path)

    def test_the_questions_go_to_the_right_base(self):
        text = verificacion.counting('postgres', self.read(POSTGRES).tables).decode()
        self.assertEqual(text.count('\\connect tienda'), 1)
        self.assertIn("select 'ATALAYA', 1, count(*) from only public.\"Con Espacios\";", text)
        text = verificacion.counting('mysql', self.read(MYSQL).tables).decode()
        self.assertIn("select 'ATALAYA', 0, count(*) from `club`.`reservas`;", text)

    def test_comparing(self):
        tables = [(b'club', b'a', 5), (b'club', b'b', 0)]
        self.assertEqual(verificacion.compared(tables, 'ATALAYA\t0\t5\nATALAYA\t1\t0\n'), [])
        self.assertEqual(verificacion.compared(tables, 'algo\nATALAYA|0|5\nATALAYA|1|2\n'), [])
        self.assertIn('a: tenía 5 filas y salen 4', verificacion.compared(tables, 'ATALAYA|0|4\nATALAYA|1|0')[0])
        self.assertEqual(len(verificacion.compared(tables, '')), 2)

    def test_the_complaint_of_the_engine_carries_no_data(self):
        text = verificacion.complaint("NOTICE: x\npsql:<stdin>:9: ERROR: duplicate key 'ana@v.es' (id)=(juan)\n")
        self.assertIn('duplicate key', text)
        self.assertNotIn('ana', text)
        self.assertNotIn('juan', text)


class Ficheros(unittest.TestCase):
    def test_sqlite(self):
        self.assertEqual(check('sqlite', sqlite()), dict(problemas=[], tablas=1, filas=5))

    def test_damaged_sqlite(self):
        good = sqlite(200)
        self.assertTrue(check('sqlite', good[:len(good) // 2])['problemas'])
        self.assertTrue(check('sqlite', good[:4096] + b'\x99' * 4096 + good[8192:])['problemas'])
        self.assertTrue(check('sqlite', b'')['problemas'])

    def test_bolt(self):
        self.assertEqual(check('bolt', bolt()), dict(problemas=[], tablas=1, filas=3))
        self.assertEqual(check('bolt', bolt(inline=True)), dict(problemas=[], tablas=1, filas=3))
        self.assertEqual(check('bolt', bolt(size=16384))['filas'], 3)

    def test_bolt_with_one_good_header_is_enough(self):
        data = bytearray(bolt())
        data[4096 + 40] ^= 1
        self.assertEqual(check('bolt', bytes(data))['problemas'], [])

    def test_damaged_bolt(self):
        good = bolt()
        both = bytearray(good)
        both[40] ^= 1
        both[4096 + 40] ^= 1
        lost = bytearray(good)
        lost[4 * 4096] = 9                      # la página dice ser otra
        for data in (b'', bytes(both), bytes(lost), good[:4 * 4096], good[:4096 * 2]):
            self.assertTrue(check('bolt', data)['problemas'])


class Semana(Escenario):
    """La comprobación entera sobre el Proxmox simulado."""

    def setUp(self):
        super().setUp()
        self.house.cts[108] = Equipo('club', servers=[['club-db-1', 'mysqld']], containers={
            'club-db-1': contenedor('sha256:mysql')})
        self.house.cts[102].inside['servers'] = [['tienda-db-1', 'postgres']]
        self.house.cts[112].inside['files_db'] = [['/srv/datos.db', 'sqlite']]
        self.copies, self.second = self.folder / 'copias', self.folder / 'segundo'
        self.now = self.house.now = SUNDAY + 60
        self.data = {(102, 'tienda-db-1', 'sql'): POSTGRES, (108, 'club-db-1', 'sql'): MYSQL,
                     (112, 'srv_datos.db', 'db'): sqlite(30)}
        self.save()
        self.engine = None                      # qué hace mal el motor de mentira
        for patcher in (mock.patch.object(central, 'MIRROR', str(self.second)),
                        mock.patch('os.path.ismount', lambda path: Path(path).exists()),
                        mock.patch.object(central.Node, 'feed', self.feed),
                        mock.patch.object(central.Node, 'pipe', self.pipe),
                        mock.patch.object(central.Node, 'databases_listing', self.listing)):
            patcher.start()
            self.addCleanup(patcher.stop)
        real = self.house.docker
        self.house.docker = lambda ct, machine, line: self.docker(real, ct, machine, line)
        self.running, self.loaded = [], []
        inside = self.house.exec
        self.house.exec = lambda ct, argv, given: inside(ct, argv, given) if argv[0] != 'df' or ct != 102 \
            else 'Filesystem 1M-blocks Used Available Capacity Mounted on\n/dev/x 80000M 24000M 1M 30% /\n'

    def save(self, when=SUNDAY - 5 * 3600):
        stamp = datetime.datetime.fromtimestamp(when).strftime('%Y%m%d%H%M%S')
        for (ct, base, ext), data in self.data.items():
            for folder in (self.copies, self.second):
                packed(folder / f'ct{ct}.{base}.{stamp}.{ext}.gz', data)

    def file(self, ct, folder=None):
        return next((folder or self.copies).glob(f'ct{ct}.*'))

    # --- lo que contestan los equipos ---------------------------------------------
    def listing(self, ct):
        inside = self.house.cts[ct].inside
        self.house.order(['pct', 'exec', str(ct), '--', 'python3', '/'])
        return dict(servidores=inside['servers'], nativos=inside.get('native', []),
                    ficheros=inside.get('files_db', []))

    def docker(self, real, ct, machine, line):
        clone = machine.name.startswith('sandbox-')
        if '{{json .Config.Cmd}}' in line and '.Image' in line:
            return f"{machine['containers'][line.split()[-1]]['image']} [\"motor\",\"--opcion\"]\n"
        if 'image inspect' in line and 'echo si' in line:
            return 'si\n' if line.split()[-1] in self.loaded or any(
                c['image'] == line.split()[-1] for c in machine['containers'].values()) else ''
        if verificacion.TEST in line:
            if not clone:
                self.house.faults.append(f'motor de prueba en el CT {ct}, que es de verdad')
            if 'docker run' in line:
                self.assertIn('--network none', line)
                self.running.append(line)
                return ''
            if '.State.Status' in line:
                return 'exited\n' if self.engine == 'no arranca' else 'running\n'
            if 'echo si' in line:
                return '' if self.engine in ('no arranca', 'se para') and (
                    self.engine == 'no arranca' or self.fed) else 'si\n'
            return ''
        if 'docker stop $ids' in line:
            if not clone:
                self.house.faults.append(f'parados los contenedores del CT {ct}, que es de verdad')
            return ''
        return real(ct, machine, line)

    fed = 0

    def feed(self, ct, argv, pieces, timeout):
        self.house.order(['pct', 'exec', str(ct), '--', 'df', *argv[:2]])
        self.assertTrue(self.house.cts[ct].name.startswith('sandbox-'))
        data = b''.join(pieces)
        if argv[0] == 'python3':
            return 0, json.dumps(check(argv[3], data)), ''
        self.fed += 1
        if self.engine == 'error':
            return 3, '', 'psql:<stdin>:4: ERROR:  relation "clientes" already exists'
        if self.engine == 'se para':
            return 2, '', 'server closed the connection unexpectedly'
        if self.engine == 'tarda':
            raise subprocess.TimeoutExpired(argv, timeout)
        with tempfile.TemporaryDirectory() as folder:
            tables = verificacion.read_dump(packed(Path(folder) / 'x.gz', data)).tables
        short = 1 if self.engine == 'pierde una fila' else 0
        return 0, ''.join(f'ATALAYA\t{n}\t{max(0, rows - short)}\n' for n, (_, _, rows) in enumerate(tables)), ''

    def pipe(self, ct, source, script, target, into=None):
        self.house.order(['pct', 'exec', str(ct), '--', 'df', *source])
        self.assertTrue(self.house.cts[into].name.startswith('sandbox-'))
        self.loaded.append(source[-1])

    # --- ayudas -----------------------------------------------------------------------
    def verify(self):
        checker = verificacion.Verifier(central, central.Node(), self.bot.box, self.bot.policy,
                                        self.house.sleep, self.house.time)
        with mock.patch.object(checker, 'clock', self.house.time):
            self.results = checker.run('prueba')
        self.clean()
        return {r['ct']: r for r in self.results}

    def clean(self):
        """Pase lo que pase: sin clones, sin snapshots de prueba y los de verdad sin tocar."""
        self.assertEqual([ct for ct, e in self.house.cts.items() if e.name.startswith('sandbox-')], [])
        self.assertEqual([s for e in self.house.cts.values() for s in e.snaps if s.startswith('sandbox_')], [])
        self.assertEqual(self.house.faults, [])
        real = {what.split()[0] for _, ct, what in self.house.touched if ct in (100, 102, 108, 110, 112, 150)}
        self.assertLessEqual(real, {'snapshot', 'delsnapshot', 'clone'})


class Restaurar(Semana):
    def test_good_copies(self):
        found = self.verify()
        self.assertEqual({ct: r['estado'] for ct, r in found.items()}, {102: 'bien', 108: 'bien', 112: 'bien'})
        self.assertEqual((found[102]['tablas'], found[102]['filas'], found[102]['version']), (3, 4, '16.15'))
        self.assertEqual((found[108]['filas'], found[112]['filas']), (5, 30))

    def test_only_the_smallest_is_cloned_and_the_other_lends_its_image(self):
        self.verify()
        self.assertEqual({ct for _, ct, what in self.house.touched if what.startswith('clone')}, {108})
        self.assertEqual(self.loaded, ['sha256:vieja'])            # la de la tienda; la del club ya estaba
        self.assertEqual(len(self.running), 2)
        self.assertTrue(all('--opcion' in line for line in self.running))

    def test_what_the_engine_answers_decides(self):
        for how, state, words in (('error', 'mal', 'already exists'), ('pierde una fila', 'mal', 'tenía 3 filas y salen 2'),
                                  ('no arranca', 'sin probar', 'no arranca'), ('se para', 'sin probar', 'se ha parado'),
                                  ('tarda', 'sin probar', 'demasiado')):
            with self.subTest(how):
                self.engine, self.fed = how, 0
                found = self.verify()[102]
                self.assertEqual(found['estado'], state)
                self.assertIn(words, found['porque'])

    def test_damaged_copies_are_all_red(self):
        def cut(path):
            path.write_bytes(path.read_bytes()[:-15])

        def unfinished(path):
            for folder in (self.copies, self.second):
                packed(folder / path.name, POSTGRES[:-60])

        def empty(path):
            for folder in (self.copies, self.second):
                packed(folder / path.name, b'')

        def other(path):
            packed(self.second / path.name, POSTGRES + b'\n')

        def one_disk(path):
            (self.second / path.name).unlink()

        def none(path):
            path.unlink()
        for damage, words in ((cut, 'dañado o cortado'), (unfinished, 'cortada'), (empty, 'cortada'), (other, 'distinta'),
                              (one_disk, 'segundo disco'), (none, 'No hay ninguna copia')):
            with self.subTest(damage.__name__):
                self.save()
                damage(self.file(102))
                found = self.verify()
                self.assertEqual(found[102]['estado'], 'mal')
                self.assertIn(words, found[102]['porque'])
                self.assertEqual(found[108]['estado'], 'bien')      # las demás se comprueban igual

    def test_an_old_copy(self):
        self.house.now += 3 * DAY
        self.assertEqual({r['estado'] for r in self.verify().values()}, {'mal'})
        self.assertIn('más de dos días', self.results[0]['porque'])

    def test_a_damaged_file_base(self):
        good = self.data[112, 'srv_datos.db', 'db']
        self.data[112, 'srv_datos.db', 'db'] = good[:4096] + b'\x99' * 4096 + good[8192:]
        self.save()
        self.assertEqual(self.verify()[112]['estado'], 'mal')

    def test_the_second_disk_is_not_mounted(self):
        import shutil
        shutil.rmtree(self.second)
        self.assertIn('no está montado', self.verify()[102]['porque'])

    def test_without_second_disk_nothing_is_missed(self):
        with mock.patch.object(central, 'MIRROR', ''):
            self.assertEqual(self.verify()[102]['estado'], 'bien')

    def test_half_the_rows_of_last_week(self):
        self.verify()
        self.data[112, 'srv_datos.db', 'db'] = sqlite(10)
        self.save()
        found = self.verify()[112]
        self.assertEqual(found['estado'], 'mal')
        self.assertIn('la semana pasada tenía 30', found['porque'])
        self.assertEqual(self.verify()[112]['estado'], 'bien')     # avisado una vez, es la nueva medida

    def test_a_base_without_docker_is_said_and_not_restored(self):
        self.house.cts[112].inside.update(files_db=[], native=['mariadb'])
        self.data = {(112, 'mariadb', 'sql'): MYSQL}
        self.save()
        found = self.verify()[112]
        self.assertEqual(found['estado'], 'a mano')
        self.assertIn('no se restauran solas', found['porque'])

    def test_a_ct_that_cannot_be_cloned_gives_way_to_the_next(self):
        self.bot.policy.block(108, 'no quedó bien')
        self.verify()
        self.assertEqual({ct for _, ct, what in self.house.touched if what.startswith('clone')}, {102})

    def test_nowhere_to_try_is_not_a_good_copy(self):
        self.house.storage['local-lvm'][1] = 95.0
        found = self.verify()
        self.assertEqual({r['estado'] for r in found.values()}, {'sin probar'})
        self.assertIn('95 %', found[102]['porque'])

    def test_the_clone_does_not_start(self):
        self.house.trap = lambda argv: 'falla' if argv[:2] == ['pct', 'start'] else None
        self.assertEqual({r['estado'] for r in self.verify().values()}, {'sin probar'})

    def test_the_result_stays_in_the_history(self):
        self.verify()
        done = [op for op in historial.Journal().operations() if op['tipo'] == 'verificar']
        self.assertEqual({(op['ct'], op['resultado']) for op in done},
                         {(102, 'hecho'), (108, 'hecho'), (112, 'hecho')})


class Domingo(Semana):
    def cards(self):
        return [t for t in self.house.texts() if 'opias' in t]

    def test_every_sunday_once(self):
        self.state['verified'] = SUNDAY - 7 * DAY
        self.turn()
        self.turn()
        self.assertEqual(len(self.cards()), 1)
        self.assertIn('Las copias se restauran bien', self.cards()[0])
        self.assertIn('3 de 3', self.cards()[0])
        self.clean()

    def test_not_before_nine_nor_on_another_day(self):
        for when in (SUNDAY - 60, SUNDAY + DAY, SUNDAY - DAY):
            self.setUp()
            self.house.now = when
            self.turn()
            self.assertEqual(self.cards(), [])
            self.assertFalse(self.running)

    def test_a_week_without_checking_is_told(self):
        self.state['verified'] = SUNDAY - 7 * DAY
        self.bot.quiet = lambda: False
        self.turn()
        self.assertEqual(self.cards(), [])
        self.house.now = SUNDAY + 16 * 3600
        self.turn()
        self.turn()
        self.assertEqual(len(self.cards()), 1)
        self.assertIn('no ha estado tranquilo', self.cards()[0])

    def test_paused_it_does_not_clone(self):
        self.bot.policy.pause(self.house.now + 3600, 'telegram')
        self.turn()
        self.assertFalse(self.running)
        self.house.now += 2 * 3600
        self.turn()
        self.assertIn('Las copias se restauran bien', self.text())

    def test_switched_off(self):
        with mock.patch.dict(app.CFG, verificar_copias=False):
            self.turn()
        self.assertFalse(self.running)

    def test_a_bad_copy_is_red_and_does_not_block_the_patches(self):
        self.engine = 'pierde una fila'
        self.turn()
        self.assertTrue(self.cards()[0].startswith('🔴'))
        self.assertIn('Qué hacer', self.cards()[0])
        self.assertEqual(self.bot.policy.blocks(), {})
        self.assertIsNone(self.bot.policy.decide(102, 'parches', 'noche'))

    def test_a_cut_at_every_step_leaves_nothing_behind(self):
        self.turn()
        total = len(self.house.orders)
        self.assertIn('Las copias se restauran bien', self.text())
        for how in ('corte', 'corte después'):
            for at in range(1, total, 3):
                self.doCleanups()
                self.setUp()
                self.house.trap = lambda argv: how if len(self.house.orders) == at else None
                try:
                    self.turn()
                except Corte:
                    self.house.trap = None
                    self.house.reboot()
                    self.start()
                for _ in range(3):
                    self.turn()
                self.clean()
                self.assertEqual(len(self.cards()), 1, (how, at))

    def test_cut_again_and_again_it_gives_up_and_says_so(self):
        for _ in range(4):
            self.house.trap = lambda argv: 'corte' if argv[:2] == ['pct', 'clone'] else None
            try:
                self.turn()
            except Corte:
                pass
            self.house.trap = None
            self.house.reboot()
            self.start()
        self.turn()
        self.assertIn('Se ha cortado dos veces', self.text())
        self.clean()


class Consola(Semana):
    def test_by_hand_also_when_paused_and_it_reaches_telegram(self):
        self.bot.policy.pause(self.house.now + 3600, 'telegram')
        with mock.patch.object(app, 'load_central', lambda: central), mock.patch.dict(sys.modules, sandbox=box), \
                mock.patch.object(app.Service.__init__, '__defaults__', self.quick(app.Service.__init__)):
            app.verify_copies()
        self.assertIn('Las copias se restauran bien', self.noise.getvalue())
        self.turn()
        self.assertIn('Las copias se restauran bien', self.text())

    def quick(self, init):
        import contextlib
        import inspect
        given = dict(lock=contextlib.nullcontext, sleep=self.house.sleep, clock=self.house.time)
        return tuple(given.get(name, p.default) for name, p in inspect.signature(init).parameters.items()
                     if p.default is not inspect.Parameter.empty)


class Cuando(unittest.TestCase):
    def test_the_sunday_that_counts(self):
        for offset in (0, 3600, 5 * DAY, 7 * DAY - 1):
            self.assertEqual(copias.last_sunday(SUNDAY + offset), SUNDAY)
        self.assertEqual(copias.last_sunday(SUNDAY - 1), SUNDAY - 7 * DAY)

    def test_without_saying_anything_it_follows_the_sandbox(self):
        for value, sandbox, expected in ((None, True, True), (None, False, False), (True, False, True), (False, True, False)):
            self.assertEqual(verificacion.enabled(dict(verificar_copias=value, sandbox=dict(activo=sandbox))), expected)


if __name__ == '__main__':
    unittest.main()
