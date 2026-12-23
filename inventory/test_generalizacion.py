"""El examen con casos nuevos: al azar, sin pistas, sin apuntar nada y sin que la clave llegue a quien responde."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_cobertura import Casa
from test_mecanico import done

import generalizacion as g
from bot import fallos
from bot.investigador import Casos
from bot.memoria import Memoria

FOUND = dict(estado='decidida', accion='esperar', aplica=[['CVE-1', 112, 'no afecta', 'verificado', 'x']])


class Elegir(Casa):
    def setUp(self):
        super().setUp()
        self.rescan(*[(name, f'CVE-2026-{n}', level) for n, (name, level) in enumerate(
            [('zlib', 'MEDIUM'), ('perl', 'MEDIUM'), ('tar', 'MEDIUM'), ('sed', 'MEDIUM'), ('grep', 'LOW'), ('gawk', 'UNKNOWN')])])
        self.cases = g.never(self.bot, self.house.now)
        self.rows = {112: fallos.records(112)}

    def test_every_kind_gets_its_turn_before_the_biggest_repeats(self):
        for seed in range(6):
            chosen = g.draw(self.cases, self.rows, 3, seed)
            self.assertEqual({g.kind(self.cases[name], self.rows)[0] for name in chosen}, {'media', 'baja', 'desconocida'})

    def test_the_seed_decides_and_nothing_else(self):
        self.assertEqual(g.draw(self.cases, self.rows, 4, 7), g.draw(dict(reversed(self.cases.items())), self.rows, 4, 7))
        self.assertGreater(len({tuple(g.draw(self.cases, self.rows, 4, seed)) for seed in range(9)}), 1)
        self.assertEqual(len(g.draw(self.cases, self.rows, 99, 1)), 6)

    def test_what_was_already_looked_at_is_left_out(self):
        name = sorted(self.cases)[0]
        book = Casos()
        book.rows[name] = dict(self.cases[name], estado='resuelta', consultas=4, fin=1, visto=1)
        book.save()
        self.assertNotIn(name, g.never(self.bot, self.house.now))

    def test_answering_leaves_no_trace(self):
        case = self.cases[sorted(self.cases)[0]]
        folder = Casos().path.parent
        before, state = {p: p.read_bytes() for p in folder.rglob('*') if p.is_file()}, copy.deepcopy(self.state)
        told = []

        def model(system, messages, tools):
            told.append(json.dumps(messages, ensure_ascii=False))
            return [done()]
        with mock.patch.object(Memoria, 'hints', side_effect=AssertionError('sin pistas')):
            found = g.answer(self.bot, case, model)
        self.assertTrue(found['estado'])
        self.assertIn(case['que'], told[0])
        self.assertEqual({p: p.read_bytes() for p in folder.rglob('*') if p.is_file()}, before)
        self.assertEqual(self.state, state)


class Corregir(unittest.TestCase):
    def test_marks(self):
        key = dict(acciones=['esperar'], cves={'CVE-1': 'no afecta'})
        self.assertTrue(g.mark(key, FOUND)[0])
        self.assertFalse(g.mark(dict(acciones=['quitar']), FOUND)[0])
        self.assertFalse(g.mark(key, dict(FOUND, estado='estancada'))[0])
        self.assertFalse(g.mark(dict(acciones=['esperar'], cves={'CVE-1': 'afecta'}), FOUND)[0])
        self.assertIsNone(g.mark(key, dict(error='429'))[0])

    def test_what_was_only_documented_is_not_held_against_it(self):
        documented = dict(FOUND, aplica=[['CVE-1', 112, 'no afecta', 'documentado', 'x']])
        self.assertTrue(g.mark(dict(acciones=['esperar'], cves={'CVE-1': 'afecta'}), documented)[0])

    def test_it_waits_its_turn_and_never_repeats(self):
        asked, turns = [], iter([True, False, False])
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(g, 'answer', lambda _, case, __: asked.append(case['firma']) or FOUND), \
                mock.patch.object(g, 'Cuota', lambda: mock.Mock(may=lambda *_: next(turns))), mock.patch.object(g.time, 'sleep') as slept, mock.patch('builtins.print'):
            path = Path(folder, 'r.json')
            path.write_text(json.dumps({'a': FOUND}), encoding='utf-8')
            g.respond(mock.Mock(), [dict(firma='a'), dict(firma='b'), dict(firma='c')], path)
            self.assertEqual((asked, slept.call_count, sorted(json.loads(path.read_text(encoding='utf-8')))), (['b', 'c'], 1, ['a', 'b', 'c']))


if __name__ == '__main__':
    unittest.main()
