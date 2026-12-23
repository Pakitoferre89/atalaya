"""Un cambio se juzga fallo a fallo: qué quita, qué deja y qué trae."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_fallos import scan

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bot import comprobacion, fallos

NOW = 1798000000
WEB, DB = 'web-1', 'db-1'


class Juicio(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(mock.patch.dict(os.environ, ATALAYA_DATOS=folder.name))
        self.old = set()                    # lo que la base de hoy dice de lo que había
        self.save(NOW, web=scan(dict(zlib='1', curl='1'), [('zlib', 'CVE-1', 'CRITICAL', '2'), ('curl', 'CVE-2', 'HIGH', '2')]),
                  db=scan(dict(perl='5'), [('perl', 'CVE-9', 'HIGH', '')]))

    @staticmethod
    def analysis(at, base='lunes', **parts):
        found = fallos.Analisis(112, at, dict(version='1', base=base))
        for name, data in parts.items():
            found.add(f'{name}-1', 'imagen', data)
        return found

    def save(self, at, **parts):
        fallos.store(self.analysis(at, **parts), lambda *_: set())

    def result(self, web, base='lunes'):
        found = self.analysis(NOW + 600, base, **({'web': web} if web else {}))
        return comprobacion.compared(112, found, {WEB}, lambda name, raw: self.old)

    def why(self, web, kev=(), wanted=(), **more):
        return comprobacion.objection(self.result(web, **more), wanted, set(kev))

    def test_what_goes_what_stays_and_what_is_new_one_by_one(self):
        found = self.result(scan(dict(zlib='2', curl='1', nghttp='3'), [('curl', 'CVE-2', 'HIGH', '2'), ('nghttp', 'CVE-3', 'MEDIUM', '')]))
        self.assertEqual([[r['cve'] for r in found[k]] for k in ('fuera', 'siguen', 'nuevos')], [['CVE-1'], ['CVE-2'], ['CVE-3']])
        self.assertEqual((found['fuera'][0]['antes'], found['fuera'][0]['despues']), (['1'], ['2']))

    def test_it_does_not_touch_the_real_records(self):
        before = fallos.records(112)
        self.result(scan(dict(zlib='2', curl='2')))
        self.assertEqual(fallos.records(112), before)

    def test_the_other_components_do_not_count(self):
        found = self.result(scan(dict(zlib='2', curl='2')))
        self.assertNotIn('CVE-9', str(found))
        self.assertEqual(comprobacion.objection(found), '')

    def test_fewer_flaws_but_the_wanted_one_is_still_there(self):
        still = scan(dict(zlib='1', curl='2'), [('zlib', 'CVE-1', 'CRITICAL', '2')])
        self.assertIn('CVE-1', self.why(still, wanted=['web-1|zlib|CVE-1']))
        self.assertEqual(self.why(still, wanted=['web-1|curl|CVE-2']), '')

    def test_the_wanted_flaw_moved_to_another_package_is_still_there(self):
        moved = scan({'zlib-ng': '1', 'curl': '2'}, [('zlib-ng', 'CVE-1', 'CRITICAL', '')])
        self.assertIn('CVE-1', self.why(moved, wanted=['web-1|zlib|CVE-1']))

    def test_a_new_one_as_serious_as_what_it_removes_does_not_go_in(self):
        self.assertIn('CVE-7', self.why(scan(dict(zlib='2', curl='2', x='1'), [('x', 'CVE-7', 'CRITICAL', '')])))

    def test_a_less_serious_one_is_allowed_unless_it_is_being_exploited(self):
        new = scan(dict(zlib='2', curl='2', x='1'), [('x', 'CVE-7', 'MEDIUM', '')])
        self.assertEqual(self.why(new), '')
        self.assertIn('explotando', self.why(new, kev=['CVE-7']))

    def test_removing_nothing_it_may_not_bring_anything_serious(self):
        same = [('zlib', 'CVE-1', 'CRITICAL', '2'), ('curl', 'CVE-2', 'HIGH', '2')]
        self.assertEqual(self.why(scan(dict(zlib='1', curl='1'), same)), '')
        self.assertIn('CVE-7', self.why(scan(dict(zlib='1', curl='1', x='1'), same + [('x', 'CVE-7', 'HIGH', '')])))

    def test_what_only_the_new_trivy_database_knows_is_not_blamed_on_the_change(self):
        self.old = {('CVE-7', 'zlib')}
        self.assertEqual(self.why(scan(dict(zlib='2', curl='2'), [('zlib', 'CVE-7', 'CRITICAL', '')]), base='martes'), '')

    def test_without_a_complete_analysis_it_is_not_approved(self):
        self.assertIn('no se ha podido', self.why(None).lower())
        self.assertIn('no se ha podido', self.why(scan({})).lower())
        self.assertIn('uno a uno', comprobacion.objection(None))

    def test_an_old_analysis_of_the_real_machine_is_not_good_to_compare(self):
        found = self.analysis(NOW + fallos.OLD + 9, web=scan(dict(zlib='2', curl='2')))
        self.assertIsNone(comprobacion.compared(112, found, {WEB}, lambda *_: set()))

    def test_the_real_machine_is_asked_for_exactly_what_the_trial_promised(self):
        wanted = comprobacion.promised(self.result(scan(dict(zlib='2', curl='2'))))
        self.assertEqual(sorted(wanted), ['web-1|curl|CVE-2', 'web-1|zlib|CVE-1'])
        self.save(NOW + 900, web=scan(dict(zlib='2', curl='1'), [('curl', 'CVE-2', 'HIGH', '2')]), db=scan(dict(perl='5')))
        self.assertEqual([r['cve'] for r in comprobacion.unkept(112, wanted)], ['CVE-2'])

    def test_a_component_nobody_can_see_does_not_keep_the_promise(self):
        wanted = comprobacion.promised(self.result(scan(dict(zlib='2', curl='2'))))
        found = self.analysis(NOW + 900, db=scan(dict(perl='5')))
        found.missing(WEB, 'no se ha podido')
        fallos.store(found, lambda *_: set())
        self.assertEqual(len(comprobacion.unkept(112, wanted)), 2)


if __name__ == '__main__':
    unittest.main()
