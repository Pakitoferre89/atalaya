"""La lista de investigaciones llega entera al panel 08: por partes, sin recortes y sin mezclar envíos."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from test_ejecutor import Manos

from bot import afectados, cuaderno, impacto
from bot.investigador import Casos

JS = Path(__file__).resolve().parents[1] / 'atalaya-ui' / 'cuaderno.js'


def size(value):
    return len(json.dumps(value, ensure_ascii=False).encode())


class Envio(Manos):
    def setUp(self):
        super().setUp()
        self.told, self.broken = [], set()

        def push(bot, events, start, **labels):
            if labels.get('tipo') in self.broken:
                raise RuntimeError('Loki no contesta')
            self.told.extend(dict(json.loads(json.dumps(e)), etiqueta=labels.get('tipo'), ns=start) for e in events)
        self.swap(type(self.bot), 'push', push)

    def fill(self, count, state='decidida', **decision):
        self.decide('persona', name='caso0')
        cases = Casos()
        base = cases.rows.pop('caso0')
        base['decision'].update(decision)
        for n in range(count):
            cases.rows[f'caso{n}'] = dict(json.loads(json.dumps(base)), firma=f'caso{n}', estado=state, que=f'Fallo {n}', claves=[[112, f'k{n}']])
        cases.save()

    def publish(self, later=3600):
        self.house.now += later
        start = len(self.told)
        with mock.patch.object(impacto, 'pressure', lambda *_: {}):
            self.bot.publish_notebook(self.house.now)
        return self.told[start:]

    def manifest(self):
        return next(e for e in reversed(self.told) if e['etiqueta'] == 'investigaciones')

    def rows(self):
        head = self.manifest()
        pieces = {e['trozo']: e for e in self.told if e['etiqueta'] == 'investigaciones_filas' and e['lote'] == head['lote']}
        self.assertEqual(sorted(pieces), list(range(head['trozos'])))
        return [row for n in sorted(pieces) for row in pieces[n]['filas']]

    def test_every_case_arrives_open_or_closed_and_only_once(self):
        self.fill(400)
        cases = Casos()
        for n in range(0, 400, 3):
            cases.rows[f'caso{n}']['estado'] = 'resuelta'
        cases.save()
        self.publish()
        rows = self.rows()
        self.assertEqual(sorted(r['id'] for r in rows), sorted(Casos().rows))
        self.assertEqual(self.manifest()['total'], 400)

    def test_big_evidence_makes_more_parts_never_fewer_cases(self):
        self.fill(300, causa='c' * 3000, explicacion='e' * 3000, pruebas=['p' * 500] * 30)
        self.publish()
        self.assertEqual(len(self.rows()), 300)
        self.assertGreater(self.manifest()['trozos'], 10)
        for line in (e for e in self.told if e['etiqueta'] == 'investigaciones_filas'):
            self.assertLess(size(line), 250_000)
        self.assertLess(size(self.manifest()), 100_000)
        self.assertNotIn('filas', self.manifest())

    def test_the_detail_is_not_cut(self):
        self.fill(1, causa='c' * 2500, explicacion='e' * 2500, pruebas=[f'prueba {n}' for n in range(20)],
                  fuentes=[dict(quien=f'F{n}', url=f'https://f{n}.org', hora=1, citada=True, clase='oficial') for n in range(30)])
        self.publish()
        row = self.rows()[0]
        self.assertEqual((len(row['causa']), len(row['decision']), len(row['pruebas']), len(row['fuentes']), row['leidas']), (2500, 2500, 20, 30, 30))

    def test_one_enormous_case_is_shortened_and_says_so_instead_of_vanishing(self):
        self.fill(3, pruebas=['p' * 3900] * 200)
        self.publish()
        rows = self.rows()
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r['recortada'] and size(r) < afectados.PIECE for r in rows))

    def test_the_parts_go_before_the_index_that_announces_them(self):
        self.fill(300, causa='c' * 3000)
        sent = [e['etiqueta'] for e in self.publish() if e['etiqueta'].startswith('investigaciones')]
        self.assertEqual(sent[-1], 'investigaciones')
        self.assertNotIn('investigaciones', sent[:-1])

    def test_unchanged_cases_are_not_sent_again_until_the_refresh(self):
        self.fill(5)
        self.publish()
        lote = self.manifest()['lote']
        with mock.patch.object(cuaderno, 'Cuota', lambda: mock.Mock(told=lambda now: 'otra')):
            cases = Casos()
            cases.save()
            again = self.publish(60)
        self.assertNotIn('investigaciones_filas', [e['etiqueta'] for e in again])
        self.assertEqual(self.manifest()['lote'], lote)
        again = self.publish(cuaderno.REFRESH + 1)
        self.assertIn('investigaciones_filas', [e['etiqueta'] for e in again])

    def test_a_lost_part_keeps_the_last_complete_list_and_says_so_then_retries(self):
        self.fill(5)
        self.publish()
        good = self.manifest()
        self.fill(9)
        self.broken = {'investigaciones_filas'}
        self.assertRaises(RuntimeError, self.publish)
        told = self.manifest()
        self.assertEqual((told['lote'], told['total'], told['hora']), (good['lote'], 5, good['hora']))
        self.assertTrue(told['fallo'])
        self.broken = set()
        self.publish(60)
        self.assertEqual(len(self.rows()), 9)
        self.assertNotIn('fallo', self.manifest())

    def test_a_rejected_index_is_sent_again(self):
        self.fill(5)
        self.broken = {'investigaciones'}
        self.assertRaises(RuntimeError, self.publish)
        self.broken = set()
        self.publish(60)
        self.assertEqual(len(self.rows()), 5)

    def test_a_big_list_is_not_resent_every_few_seconds(self):
        self.fill(300, causa='c' * 3000)
        self.publish()
        lote = self.manifest()['lote']
        self.fill(301, causa='c' * 3000)
        self.publish(20)
        self.assertEqual(self.manifest()['lote'], lote)
        self.publish(600)
        self.assertEqual(len(self.rows()), 301)

    def test_after_a_restart_the_parts_are_sent_again(self):
        self.fill(5)
        self.publish()
        cls = type(self.bot)
        for name in ('sheets', 'marks', 'worked', 'sent_cases', 'good_index', 'cases_after'):
            self.bot.__dict__.pop(name, None)
        again = self.publish(60)
        self.assertIn('investigaciones_filas', [e['etiqueta'] for e in again])
        self.assertEqual(len(self.rows()), 5)


@unittest.skipUnless(shutil.which('node'), 'Dibuja con Node.js, y aquí no está.')
class Juntar(unittest.TestCase):
    """Lo que hace el navegador con lo que llega."""

    def junta(self, manifests, pieces, memo=None, now=1000):
        code = ('const h = {esc: String, num: String, icon: () => ""}, fecha = x => "el " + x, hace = s => s + " s";\n'
                + JS.read_text(encoding='utf-8')
                + '''
const x = JSON.parse(require("fs").readFileSync(0)), memo = x.memo;
const D = {[HOJA]: [{lines: x.manifests.map(m => JSON.stringify(m))}]};
const pedir = async m => { if (x.pieces === null) throw new Error("sin red"); return x.pieces.filter(p => p.lote === m.lote).map(p => JSON.stringify(p)); };
juntarFilas(D, pedir, memo, x.now).then(d => process.stdout.write(JSON.stringify({v: leerHoja(d, "investigaciones"), memo})));''')
        data = dict(manifests=manifests, pieces=pieces, memo=memo or {}, now=now)
        done = subprocess.run(['node', '-e', code], input=json.dumps(data), capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(done.returncode, 0, done.stderr[-800:])
        return json.loads(done.stdout)

    @staticmethod
    def sheet(lote, hora, count, parts=2, **more):
        rows = [dict(id=f'{lote}-{n}') for n in range(count)]
        head = dict(tipo='investigaciones', hora=hora, lote=lote, trozos=parts, total=count, enviado=hora, **more)
        return head, [dict(lote=lote, trozo=n, trozos=parts, filas=rows[n::parts]) for n in range(parts)]

    def test_it_puts_the_parts_together_and_duplicates_count_once(self):
        head, parts = self.sheet('a', 900, 5)
        found = self.junta([head], parts + parts[::-1])['v']
        self.assertEqual(sorted(r['id'] for r in found['filas']), [f'a-{n}' for n in range(5)])
        self.assertFalse(found.get('aviso'))

    def test_an_incomplete_send_shows_the_previous_complete_one_with_its_age(self):
        old, old_parts = self.sheet('a', 400, 4)
        new, new_parts = self.sheet('b', 900, 6)
        found = self.junta([old, new], old_parts + new_parts[:1])['v']
        self.assertEqual(([r['id'][0] for r in found['filas']], found['total']), (['a'] * 4, 4))
        self.assertIn('faltan 1 de 2 partes', found['aviso'])
        self.assertIn('600 s', found['aviso'])

    def test_parts_of_different_sends_are_never_mixed(self):
        new, new_parts = self.sheet('b', 900, 6)
        _, other = self.sheet('a', 400, 6)
        found = self.junta([new], new_parts[:1] + other[1:])['v']
        self.assertEqual(found['filas'], [])
        self.assertTrue(found['sinLista'])

    def test_fewer_rows_than_announced_is_incomplete(self):
        head, parts = self.sheet('a', 900, 6)
        parts[1]['filas'] = parts[1]['filas'][:-1]
        self.assertTrue(self.junta([head], parts)['v']['sinLista'])

    def test_without_connection_it_keeps_what_it_already_had(self):
        head, parts = self.sheet('a', 400, 4)
        memo = self.junta([head], parts)['memo']
        new, _ = self.sheet('b', 900, 6)
        found = self.junta([new], None, memo)['v']
        self.assertEqual((len(found['filas']), found['total']), (4, 4))
        self.assertIn('No se ha podido', found['aviso'])

    def test_a_send_that_failed_on_the_server_is_said(self):
        head, parts = self.sheet('a', 400, 4, fallo=950)
        found = self.junta([head], parts)['v']
        self.assertIn('Atalaya no pudo enviar', found['aviso'])

    def test_the_old_single_line_still_reads(self):
        found = self.junta([dict(tipo='investigaciones', hora=900, filas=[dict(id='x')], total=1)], [])['v']
        self.assertEqual(found['filas'], [dict(id='x')])


if __name__ == '__main__':
    unittest.main()
