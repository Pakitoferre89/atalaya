"""Lo que de verdad nos afecta: el total no cambia nunca, y sin prueba no se dice ni que sí ni que no."""
import json
import unittest

import test_regresiones  # noqa: F401  (pone la ruta)

from bot import afectados, fallos
from bot.aplicabilidad import SAID


def label(said='afecta', level='verificado', **more):
    return dict(dict(dictamen=said, nivel=level, motivo='Lo dice Debian.', cita='only affects musl', fuente='https://security-tracker.debian.org/x', quien='Debian', consultado=5,
                     condiciones=[dict(que='libc=musl', hallado='glibc', cumple=False)]), **more)


def row(cve='CVE-2026-1', part='web', package='zlib', state='pendiente', fixed='—', level='alta', **more):
    return dict(dict(componente=part, paquete=package, cve=cve, estado=state, prioridad=level, corregida=fixed, imagen='example/web:1', tipo='debian'), **more)


def book(*rows):
    return {str(n): r for n, r in enumerate(rows)}


class Contar(unittest.TestCase):
    def test_the_three_always_add_up_to_what_was_detected_whatever_it_was_concluded(self):
        rows = [row(f'CVE-2026-{n}', aplica=label(said, level)) for n, (said, level) in enumerate((s, v) for s in SAID for v in ('verificado', 'documentado', 'probable', 'contradictorio', 'indeterminado'))]
        bare = book(*({k: v for k, v in r.items() if k != 'aplica'} for r in rows))
        found, before = afectados.tally(afectados.census(book(*rows))), afectados.tally(afectados.census(bare))
        self.assertEqual(found['total'], before['total'])
        self.assertEqual(found['si'] + found['no'] + found['pendientes'], found['total'])
        self.assertEqual((found['si'], found['no'], found['contradicen'], found['documentados']), (1, 1, 3, 3))
        self.assertEqual(before['pendientes'], before['total'])

    def test_only_a_verified_no_counts_as_not_affected(self):
        for level, wanted in (('verificado', 'no'), ('documentado', '?'), ('probable', '?'), ('contradictorio', '?'), ('indeterminado', '?')):
            self.assertEqual(afectados.standing([row(aplica=label('no afecta', level))])[0], wanted)
        for level, wanted in (('verificado', 'si'), ('documentado', '?'), ('probable', '?')):
            self.assertEqual(afectados.standing([row(aplica=label('afecta', level))])[0], wanted)

    def test_a_package_without_an_answer_leaves_it_open(self):
        self.assertEqual(afectados.standing([row(aplica=label('no afecta')), row(package='zlib-dev')]), ('?', False))
        self.assertEqual(afectados.standing([row(aplica=label('no afecta')), row(package='zlib-dev', aplica=label('afecta'))])[0], 'si')

    def test_it_counts_like_the_security_panel(self):
        rows = [row(), row(package='zlib-dev'), row(part='db'), row('CVE-2026-2', state='corregido'), row('CVE-2026-3', state='sin_analizar')]
        self.assertEqual(afectados.tally(afectados.census(book(*rows)))['total'], len(fallos.once(r for r in rows if r['estado'] not in fallos.CLOSED)))

    def test_with_and_without_a_fix_and_exploited(self):
        rows = [row('CVE-2026-1', aplica=label(), fixed='2'), row('CVE-2026-2', aplica=label()), row('CVE-2026-3')]
        found = afectados.tally(afectados.census(book(*rows), {'CVE-2026-1', 'CVE-2026-3'}))
        self.assertEqual((found['si_arreglo'], found['si_sin'], found['si_kev'], found['kev_pendientes']), (1, 1, 1, 1))

    def test_telegram_says_the_same(self):
        self.assertEqual(afectados.told(afectados.tally(afectados.census(book(row(aplica=label()), row('CVE-2026-2'))))),
                         'Comprobado con fuentes oficiales: 1 nos afecta, 0 no, y 1 por determinar.')
        self.assertEqual(afectados.told(afectados.tally([])), '')


class Hoja(unittest.TestCase):
    def sheet(self, *rows, **more):
        return afectados.sheet({102: book(*rows)}, lambda ct: 'tienda', {102: 'mitienda'}, **more)

    def test_every_flaw_is_there_and_can_be_found_by_everything_asked(self):
        found = self.sheet(row(aplica=label()), row('CVE-2026-2'), row('GHSA-aaaa', part='db', package='pg'))
        self.assertEqual(found['equipos'], [[102, 'tienda', 'mitienda']])
        self.assertEqual({(p[1], p[2]) for p in found['partes']}, {('web', 'example/web:1'), ('db', 'example/web:1')})
        self.assertEqual(sum(len(g[-1]) for g in found['grupos']), found['totales']['total'])
        self.assertEqual(sorted(c for g in found['grupos'] for c in g[-1]), ['2026-1', '2026-2', 'GHSA-aaaa'])
        self.assertEqual(found['pruebas'][found['grupos'][0][7]][5], 'Debian')

    def test_what_does_not_fit_in_a_line_goes_in_another_and_nothing_is_lost(self):
        rows = [row(f'CVE-2026-{n}', package=f'paquete-{n}', part=f'web-{n % 7}') for n in range(3000)]
        part = self.sheet(*rows)
        lines = afectados.pieces(part, 20_000)
        self.assertGreater(len(lines), 3)
        self.assertEqual({(x['trozos'], n) for n, x in enumerate(lines)}, {(len(lines), x['trozo']) for x in lines})
        self.assertLess(max(len(json.dumps(x, ensure_ascii=False).encode()) for x in lines), 24_000)
        self.assertEqual([g for x in lines for g in x['grupos']], part['grupos'])
        self.assertIn('totales', lines[0])

    def test_with_nothing_there_is_still_a_sheet(self):
        self.assertEqual(len(afectados.pieces(self.sheet())), 1)


if __name__ == '__main__':
    unittest.main()
