"""Que ninguna gravedad se quede sin mirar, y que lo que se dice de la cobertura sea verdad."""
import time
import unittest
from unittest import mock

from test_fallos import scan
from test_fuentes import page
from test_investigador import Vigia
from test_regresiones import central
from test_sincronia import WEB

from bot import afectados, aplicabilidad, cobertura, fallos
from bot.investigador import Casos
from bot.lector import Fallo

HEADERS = 'linux-libc-dev'
SAYS = 'Package: linux-libc-dev (6.12)\nLinux support headers for userspace development\nThis package provides userspaces headers from the Linux kernel. These headers are used by the installed headers for GNU libc.'
ABOUT = 'https://packages.debian.org/trixie/linux-libc-dev'


def tracker(cve, source='linux', state='vulnerable', notes=''):
    return page(f'https://security-tracker.debian.org/tracker/{cve}',
                f'{cve}\nSource Package | Release | Version | Status\n{source} (PTS) | trixie | 6.12.1-1 | {state}\nNotes\n{notes}')


class Casa(Vigia):
    def setUp(self):
        super().setUp()
        self.pages, self.code = page(ABOUT, SAYS), 'no'
        self.read = self.serve
        self.enterContext(mock.patch.object(aplicabilidad.Comprobador, 'c_codigo', lambda *_: self.code))
        self.asked_pages = []

    def serve(self, url, **_):
        self.asked_pages.append(url)
        if url not in self.pages:
            raise Fallo('Contesta que eso no existe.', missing=True)
        return dict(self.pages[url])

    def rescan(self, *flaws, **packages):
        names = {f[0].replace('_', '-') for f in flaws}
        self.trivy = {WEB: ('a', scan({**{n: '1' for n in names}, **packages}, [(f[0], f[1], f[2], f[3] if len(f) > 3 else '') for f in flaws]))}
        central.analyze(central.Node(), 112)

    def tag(self, package, cve):
        return fallos.records(112)[f'{WEB}|{package}|{cve}'].get('aplica')

    def counted(self):
        return self.bot.coverage(self.house.now)


class Cabeceras(Casa):
    """Las cabeceras del núcleo no son el núcleo: se demuestra en cada equipo, no se da por supuesto."""

    def setUp(self):
        super().setUp()
        self.rescan((HEADERS, 'CVE-2026-1001', 'HIGH'), (HEADERS, 'CVE-2026-1002', 'MEDIUM'))
        self.pages.update({**tracker('CVE-2026-1001'), **tracker('CVE-2026-1002')})

    def test_with_the_owner_the_tracker_and_the_machine_it_is_proven_without_the_ai(self):
        self.think()
        label = self.tag(HEADERS, 'CVE-2026-1001')
        self.assertEqual((label['dictamen'], label['nivel'], label['por']), ('no afecta', 'verificado', 'reglas'))
        self.assertEqual((label['quien'], label['fuente']), ('Debian', ABOUT))
        self.assertTrue(self.tag(HEADERS, 'CVE-2026-1002'))
        self.assertEqual(self.asked, [])                # ni una pregunta

    def test_the_flaw_stays_open_with_its_severity_and_in_every_total(self):
        before = {k: (r['estado'], r['prioridad']) for k, r in fallos.records(112).items()}
        self.think()
        self.assertEqual({k: (r['estado'], r['prioridad']) for k, r in fallos.records(112).items()}, before)
        self.assertEqual(afectados.tally(afectados.census(fallos.records(112)))['total'], 2)

    def test_if_anything_in_the_package_could_run_it_is_not_closed(self):
        self.code = 'si'
        self.think()
        self.assertIsNone(self.tag(HEADERS, 'CVE-2026-1001'))

    def test_if_the_machine_cannot_be_read_it_is_not_closed(self):
        self.code = None
        self.think()
        self.assertIsNone(self.tag(HEADERS, 'CVE-2026-1001'))

    def test_a_flaw_that_is_also_of_another_package_is_not_closed(self):
        self.pages.update(tracker('CVE-2026-1001', source='perf-tools'))
        self.think()
        self.assertIsNone(self.tag(HEADERS, 'CVE-2026-1001'))
        self.assertTrue(self.tag(HEADERS, 'CVE-2026-1002'))

    def test_if_debian_stops_saying_it_nothing_is_closed(self):
        self.pages.update(page(ABOUT, 'Now this package ships the kernel itself, with everything that runs in it.'))
        self.think()
        self.assertIsNone(self.tag(HEADERS, 'CVE-2026-1001'))

    def test_another_package_never_gets_this_rule(self):
        self.rescan(('zlib', 'CVE-2026-1001', 'HIGH'))
        self.think()
        self.assertFalse((self.tag('zlib', 'CVE-2026-1001') or {}).get('por') == 'reglas')

    def test_it_is_renewed_before_it_expires_and_dropped_if_the_machine_changes(self):
        self.think()
        self.think(6 * 86400)
        self.assertGreater(self.tag(HEADERS, 'CVE-2026-1001')['hora'], self.house.now - 60)
        self.code = 'si'
        self.think(2 * 86400)
        self.assertIsNone(self.tag(HEADERS, 'CVE-2026-1001'))

    def test_a_case_that_was_waiting_is_closed_without_spending_a_question(self):
        self.pages = page(ABOUT, SAYS)                  # hoy la ficha no contesta
        with mock.patch.object(type(self.bot), 'next_case', lambda *_: None):
            self.think()
            self.assertIn('pendiente', {c['estado'] for c in self.cases().values()})
            self.pages.update({**tracker('CVE-2026-1001'), **tracker('CVE-2026-1002')})
            self.think(2 * 86400)
            self.think(1000)
        self.assertEqual({c['estado'] for c in self.cases().values() if c['clase'] == 'cve'}, {'sin objeto'})


class Lectura(Casa):
    """La primera pasada lee lo publicado, poco a poco, y no lo vuelve a pedir."""

    def test_each_page_is_read_once(self):
        self.rescan(('zlib', 'CVE-2026-2001', 'LOW'))
        self.pages.update(tracker('CVE-2026-2001', 'zlib', notes='Only affects the minizip tool, not built'))
        self.think()
        self.think(1000)
        mine = [url for url in self.asked_pages if url.endswith('CVE-2026-2001')]
        self.assertEqual(len(mine), 1)
        self.assertIn('Only affects the minizip tool', next(c['datos'] for c in self.cases().values()))

    def test_it_never_reads_more_than_a_few_at_a_time(self):
        self.rescan(*[('zlib', f'CVE-2026-{n}', 'LOW') for n in range(3000, 3200)])
        self.bot.first_pass(self.house.now)
        self.assertLessEqual(len(self.asked_pages), cobertura.PAGES)

    def test_a_site_that_does_not_answer_is_left_alone_for_a_while(self):
        self.rescan(*[('zlib', f'CVE-2026-{n}', 'LOW') for n in range(3000, 3030)])
        def dead(url, **_):
            self.asked_pages.append(url)
            raise Fallo('No contesta ahora: ha llegado al límite de uso.')
        self.read = dead
        self.bot.first_pass(self.house.now)
        self.bot.first_pass(self.house.now + 60)
        self.assertEqual(len(self.asked_pages), 1)


class Gravedades(Casa):
    def test_the_minor_ones_also_become_cases_one_per_package(self):
        self.rescan(('zlib', 'CVE-2026-1', 'LOW'), ('zlib', 'CVE-2026-2', 'MEDIUM'), ('curl', 'CVE-2026-3', 'UNKNOWN'))
        self.think()
        rows = [c for c in self.cases().values() if c.get('menor')]
        self.assertEqual({len(c['claves']) for c in rows}, {1, 2})
        self.assertTrue(all(c['firma'].startswith('cve|menor|debian|') for c in rows))

    def test_only_a_few_wait_at_the_same_time(self):
        self.rescan(*[(f'paquete{n}', f'CVE-2026-{n}', 'LOW') for n in range(30)])
        with mock.patch.object(type(self.bot), 'next_case', lambda *_: None):
            self.think()
            self.think(1000)
        self.assertEqual(sum(c['estado'] == 'pendiente' for c in self.cases().values()), cobertura.QUEUED)

    def test_the_next_ones_enter_as_the_others_finish(self):
        self.rescan(*[(f'paquete{n}', f'CVE-2026-{n}', 'LOW') for n in range(8)])
        for _ in range(12):
            self.think(1000)
        self.assertEqual(len(self.cases()), 8)

    def test_with_serious_ones_arriving_all_the_time_the_minor_ones_still_advance(self):
        self.rescan(*[(f'grave{n}', f'CVE-2026-9{n}', 'HIGH') for n in range(40)], ('zlib', 'CVE-2026-1', 'LOW'))
        for _ in range(4):
            self.think(1000)
        minor = next(c for c in self.cases().values() if c.get('menor'))
        self.assertNotIn(minor['estado'], ('pendiente', 'investigando'))

    def test_what_is_known_to_be_exposed_goes_before_an_equal(self):
        self.rescan(('zlib', 'CVE-2026-1', 'LOW'), ('curl', 'CVE-2026-2', 'LOW'))
        aplicabilidad.put([dict(ct=112, componente=WEB, cve='CVE-2026-1', dictamen='no se sabe', nivel='indeterminado', motivo='', porque='', cita='', fuente='', quien='', huella='', consultado=0,
                                condiciones=[dict(que='escucha:curl=red', hallado='red', cumple=True)])], set(), self.house.now)
        with mock.patch.object(type(self.bot), 'next_case', lambda *_: None):
            self.think()
        found = {c['origen']: c['expuesto'] for c in self.cases().values()}
        self.assertEqual(found, {'zlib': 1, 'curl': 0})


class Cifras(Casa):
    def test_they_always_add_up_and_say_who_determined_each(self):
        self.rescan((HEADERS, 'CVE-2026-1001', 'HIGH'), ('zlib', 'CVE-2026-1', 'LOW'), ('curl', 'CVE-2026-2', 'MEDIUM'), ('xz', 'CVE-2026-3', 'CRITICAL'))
        self.pages.update(tracker('CVE-2026-1001'))
        base = dict(ct=112, componente=WEB, motivo='', porque='', cita='', fuente='', quien='', huella='', consultado=0, condiciones=[])
        aplicabilidad.put([dict(base, cve='CVE-2026-1', dictamen='afecta', nivel='verificado'), dict(base, cve='CVE-2026-2', dictamen='afecta', nivel='documentado')], set(), self.house.now)
        with mock.patch.object(type(self.bot), 'next_case', lambda *_: None):
            self.think()
        seen = self.counted()
        self.assertEqual(seen['total'], [4, 4])
        self.assertEqual((seen['reglas'], seen['ia']), ([1, 1], [1, 1]))
        self.assertEqual((seen['sin_determinar'], seen['sin_investigar']), ([1, 1], [1, 1]))
        self.assertEqual(seen['falta'], [['Está documentado, pero falta comprobarlo en el equipo', 1]])
        self.assertEqual([row[:2] for row in seen['gravedades']], [['critica', 1]])
        self.assertEqual(seen['grupos'], [4, 3, 1])

    def test_the_same_cve_in_two_places_is_two_findings_and_one_cve(self):
        self.trivy = {name: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-2026-1', 'LOW', '')])) for name in (WEB, 'web-2')}
        central.analyze(central.Node(), 112)
        self.assertEqual(self.counted()['total'], [2, 1])

    def test_there_is_no_date_until_a_week_shows_that_it_goes_down(self):
        self.rescan(*[('zlib', f'CVE-2026-{n}', 'LOW') for n in range(10)])
        self.assertIn('7 días', self.counted()['sin_fecha'])
        book = cobertura.Libro()
        today = self.house.now
        book.data['dias'] = {time.strftime('%Y-%m-%d', time.localtime(today - n * 86400)): [10 + n * 10, 0, 10, 10] for n in range(1, 9)}
        book.save()
        seen = self.counted()
        self.assertEqual(seen['sin_fecha'], '')
        self.assertAlmostEqual(seen['fin'], today + 86400, delta=86400)
        book = cobertura.Libro()
        book.data['dias'] = {day: [10, 0, 0, 0] for day in book.data['dias']}
        book.save()
        self.assertIn('no baja', self.counted()['sin_fecha'])

    def test_the_panel_and_telegram_say_the_same(self):
        self.rescan(('zlib', 'CVE-2026-1', 'LOW'))
        with mock.patch.object(type(self.bot), 'next_case', lambda *_: None):
            self.think()
        self.assertEqual(self.bot.write_investigaciones(self.house.now)['cobertura']['sin_investigar'], [1, 1])
        self.assertIn(f"🔎 Investigados a las {time.strftime('%H:%M', time.localtime(self.house.now))}: 0 de 1", self.bot.situation(self.house.now + 600))   # la hora de la cuenta


if __name__ == '__main__':
    unittest.main()
