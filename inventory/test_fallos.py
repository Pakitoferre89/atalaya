"""La ficha de cada fallo: qué es lo mismo, qué ha cambiado y qué está arreglado de verdad."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ['ATALAYA_CONFIG'] = str(Path(__file__).with_name('config-pruebas.json'))
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bot import fallos

HOUR = 3600
DAY = 86400
WEB = 'tienda-app-1'


def scan(packages, flaws=(), kind='debian', family='debian'):
    """Lo que da Trivy: «packages» es nombre -> versión; «flaws», (paquete, CVE, gravedad, corregida)."""
    return dict(Metadata=dict(OS=dict(Family=family, Name='13.8')), Results=[dict(
        Target='x', Class='os-pkgs', Type=kind,
        Packages=[dict(Name=n, Version=v) for n, v in packages.items()],
        Vulnerabilities=[dict(PkgName=p, VulnerabilityID=c, Severity=s, InstalledVersion=packages[p],
                              **(dict(FixedVersion=f) if f else {}), Status='fixed' if f else 'affected')
                         for p, c, s, f in flaws])])


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        patcher = mock.patch.dict(os.environ, ATALAYA_DATOS=folder.name)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now, self.rescanned = 1_800_000_000, []

    def look(self, targets, base='lunes', missing=(), rescan=None, ct=102, by=None, after=HOUR):
        """Un análisis completo del equipo. «targets»: componente -> (imagen, resultado de Trivy)."""
        self.now += after

        def again(target, data):
            self.rescanned.append(target)
            return rescan[target] if rescan else set()

        found = fallos.Analisis(ct, self.now, dict(version='0.77.0', base=base))
        for target, (image, data) in targets.items():
            found.add(target, image, data)
        for target, why in dict(missing).items():
            found.missing(target, why)
        return fallos.store(found, again, by)

    def state(self, package, cve, target=WEB, ct=102):
        return fallos.records(ct)[f'{target}|{package}|{cve}']['estado']


class Complete(Case):
    def test_more_than_three_hundred_are_all_kept(self):
        many = {f'p{n}': '1' for n in range(700)}
        self.look({WEB: ('a', scan(many, [(p, 'CVE-' + p, 'HIGH', '') for p in many]))})
        self.assertEqual(len(fallos.read(102)['fallos']), 700)

    def test_every_package_of_the_same_flaw_is_kept(self):
        self.look({WEB: ('a', scan(dict(libc6='1', libcbin='1'), [('libc6', 'CVE-1', 'HIGH', '2'), ('libcbin', 'CVE-1', 'HIGH', '2')]))})
        self.assertEqual({row['paquete'] for row in fallos.read(102)['fallos']}, {'libc6', 'libcbin'})

    def test_it_says_when_with_what_and_what_was_covered(self):
        self.look({WEB: ('sha256:a', scan(dict(zlib='1')))}, missing={'Programas a mano': 'sin espacio'})
        seen = fallos.read(102)
        self.assertEqual((seen['hora'], seen['trivy'], seen['base']), (self.now, '0.77.0', 'lunes'))
        self.assertEqual(seen['cobertura'][WEB]['paquetes'], 1)
        self.assertEqual(seen['cobertura'][WEB]['imagen'], 'sha256:a')
        self.assertEqual(seen['cobertura']['Programas a mano']['estado'], 'sin analizar')

    def test_a_half_written_file_is_not_read_as_no_flaws(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '2')]))})
        fallos.path(102).write_text('{"fallos": [')
        self.assertIsNone(fallos.read(102))

    def test_an_older_analysis_does_not_overwrite_a_newer_one(self):
        self.look({WEB: ('a', scan(dict(zlib='2')))})
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '2')]))}, after=-2 * HOUR)
        self.assertEqual(fallos.read(102)['fallos'], [])
        self.assertEqual(fallos.records(102), {})

    def test_what_could_not_be_scanned_keeps_its_flaws(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '2')]))})
        self.look({}, missing={WEB: 'sin espacio'})
        self.assertEqual([row['cve'] for row in fallos.read(102)['fallos']], ['CVE-1'])
        self.assertEqual(self.state('zlib', 'CVE-1'), 'sin_analizar')


class Identity(Case):
    def test_another_image_with_the_same_flaw_is_the_same_record(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '2')]))})
        first = self.now
        self.look({WEB: ('b', scan(dict(zlib='1.1'), [('zlib', 'CVE-1', 'HIGH', '2')]))})
        (record,) = fallos.records(102).values()
        self.assertEqual((record['desde'], record['estado'], record['imagen']), (first, 'pendiente', 'b'))

    def test_a_recreated_container_is_the_same_component(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '2')]))})
        self.look({'0a1b2c3d4e5f_' + WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '2')]))})
        self.assertEqual(len(fallos.records(102)), 1)

    def test_a_renamed_package_with_the_flaw_is_not_a_fix(self):
        self.look({WEB: ('a', scan(dict(libssl3='1'), [('libssl3', 'CVE-1', 'HIGH', '')]))})
        first = self.now
        self.look({WEB: ('b', scan(dict(libssl3t64='1.1'), [('libssl3t64', 'CVE-1', 'HIGH', '')]))})
        (record,) = fallos.records(102).values()
        self.assertEqual((record['paquete'], record['desde'], record['estado']), ('libssl3t64', first, 'sin_correccion'))
        self.assertEqual(fallos.outcome(102, 0)['resueltos'], [])


class Solved(Case):
    def before(self, **more):
        self.look({WEB: ('a', scan(dict(zlib='1', curl='1'), [('zlib', 'CVE-1', 'HIGH', '2'), ('curl', 'CVE-2', 'HIGH', '')]))}, **more)
        self.started = self.now

    def test_a_new_version_without_the_flaw_is_fixed_and_verified(self):
        self.before()
        self.look({WEB: ('b', scan(dict(zlib='2', curl='1'), [('curl', 'CVE-2', 'HIGH', '')]))},
                  by=dict(quien='programada', tipo='desplegar', id='op1'))
        record = fallos.records(102)[f'{WEB}|zlib|CVE-1']
        self.assertEqual((record['estado'], record['antes'], record['despues']), ('corregido', ['1'], ['2']))
        self.assertEqual((record['verificado'], record['quien'], record['operacion']), (self.now, 'programada', 'op1'))
        self.assertEqual(record['duracion'], HOUR)
        self.assertEqual(self.state('curl', 'CVE-2'), 'sin_correccion')

    def test_fewer_flaws_but_the_target_is_still_there(self):
        self.before()
        self.look({WEB: ('b', scan(dict(zlib='1.5', curl='2'), [('zlib', 'CVE-1', 'HIGH', '2')]))})
        self.assertEqual(self.state('zlib', 'CVE-1'), 'pendiente')
        self.assertEqual(self.state('curl', 'CVE-2'), 'corregido')

    def test_a_removed_package_is_told_apart(self):
        self.before()
        self.look({WEB: ('b', scan(dict(curl='1'), [('curl', 'CVE-2', 'HIGH', '')]))})
        self.assertEqual(self.state('zlib', 'CVE-1'), 'eliminado')

    def test_losing_sight_of_the_system_packages_is_not_a_fix(self):
        self.before()
        lost = dict(Metadata={}, Results=[dict(Target='app', Class='lang-pkgs', Type='node-pkg', Packages=[dict(Name='vite', Version='5')])])
        self.look({WEB: ('b', lost)})
        self.assertEqual(self.state('zlib', 'CVE-1'), 'sin_analizar')
        self.assertEqual({row['cve'] for row in fallos.read(102)['fallos']}, {'CVE-1', 'CVE-2'})

    def test_no_packages_at_all_is_not_clean(self):
        self.before()
        self.look({WEB: ('b', dict(Results=[dict(Target='x', Class='secret')]))})
        self.assertEqual(self.state('zlib', 'CVE-1'), 'sin_analizar')

    def test_a_container_that_is_gone_is_confirmed_a_day_later(self):
        self.before()
        self.look({'otro': ('c', scan(dict(vim='1')))})
        self.assertEqual(self.state('zlib', 'CVE-1'), 'sin_analizar')
        self.look({'otro': ('c', scan(dict(vim='1')))}, after=DAY)
        self.assertEqual(self.state('zlib', 'CVE-1'), 'eliminado')

    def test_a_stopped_container_is_never_taken_for_removed(self):
        self.before()
        for _ in range(3):
            found = fallos.Analisis(102, self.now + DAY, dict(version='0.77.0', base='lunes'))
            found.missing(WEB, 'Contenedor parado: no se analiza', stopped=True)
            fallos.store(found, None)
            self.now += DAY
        self.assertEqual(self.state('zlib', 'CVE-1'), 'sin_analizar')
        self.assertEqual(fallos.listed(102, self.now), [])           # no se ejecuta: no se decide nada con él

    def test_an_old_analysis_is_not_good_to_decide(self):
        self.before()
        self.assertEqual(len(fallos.listed(102, self.now)), 2)
        with self.assertRaises(fallos.Old):
            fallos.listed(102, self.now + 4 * DAY)
        self.assertEqual(len(fallos.listed(102, self.now + 4 * DAY, old=True)), 2)
        self.assertIsNone(fallos.listed(999))

    def test_it_comes_back(self):
        self.before()
        clean = {WEB: ('b', scan(dict(zlib='2', curl='1'), [('curl', 'CVE-2', 'HIGH', '')]))}
        self.look(clean)
        self.look({WEB: ('a', scan(dict(zlib='1', curl='1'), [('zlib', 'CVE-1', 'HIGH', '2'), ('curl', 'CVE-2', 'HIGH', '')]))})
        record = fallos.records(102)[f'{WEB}|zlib|CVE-1']
        self.assertEqual((record['estado'], record['reapariciones']), ('reaparecido', [self.now]))
        self.assertEqual(record['desde'], self.started)
        self.assertIn('CVE-1', [r['cve'] for r in fallos.outcome(102, self.now)['reaparecidos']])
        self.look(clean)
        self.assertEqual(self.state('zlib', 'CVE-1'), 'corregido')

    def test_a_mitigated_flaw_is_still_active(self):
        self.before()
        fallos.mitigated(102, f'{WEB}|curl|CVE-2', 'Puerto cerrado', self.now)
        self.look({WEB: ('a', scan(dict(zlib='1', curl='1'), [('zlib', 'CVE-1', 'HIGH', '2'), ('curl', 'CVE-2', 'HIGH', '')]))})
        self.assertEqual(self.state('curl', 'CVE-2'), 'mitigado')
        self.assertIn('curl', {r['paquete'] for r in fallos.active(102)})


class AnotherDatabase(Case):
    def test_the_same_version_no_longer_listed_is_no_merit(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '')]))})
        self.look({WEB: ('a', scan(dict(zlib='1')))}, base='martes')
        self.assertEqual(self.state('zlib', 'CVE-1'), 'retirado')
        self.assertEqual(fallos.outcome(102, 0)['resueltos'], [])

    def test_a_change_of_version_is_checked_against_the_old_inventory(self):
        for still, expected in (({('CVE-1', 'zlib')}, 'corregido'), (set(), 'retirado')):
            with self.subTest(expected):
                self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '')]))}, ct=still and 1 or 2)
                self.look({WEB: ('b', scan(dict(zlib='2')))}, base='martes', rescan={WEB: still}, ct=still and 1 or 2)
                self.assertEqual(self.state('zlib', 'CVE-1', ct=still and 1 or 2), expected)

    def test_with_the_same_database_nothing_is_scanned_again(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '')]))})
        self.look({WEB: ('b', scan(dict(zlib='2')))})
        self.assertEqual((self.state('zlib', 'CVE-1'), self.rescanned), ('corregido', []))

    def test_if_it_cannot_be_checked_nothing_is_written(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '')]))})

        def broken(*_):
            raise RuntimeError('Trivy no contesta')
        found = fallos.Analisis(102, self.now + 1, dict(version='0.77.0', base='martes'))
        found.add(WEB, 'b', scan(dict(zlib='2')))
        with self.assertRaises(RuntimeError):
            fallos.store(found, broken)
        self.assertEqual(self.state('zlib', 'CVE-1'), 'sin_correccion')
        self.assertEqual(fallos.read(102)['base'], 'lunes')

    def test_what_the_change_brings_is_told_from_what_the_database_brings(self):
        self.look({WEB: ('a', scan(dict(zlib='1', curl='1')))})
        since = self.now
        self.look({WEB: ('b', scan(dict(zlib='2', curl='1'), [('zlib', 'CVE-7', 'HIGH', ''), ('curl', 'CVE-8', 'HIGH', '')]))},
                  base='martes', rescan={WEB: {('CVE-8', 'curl')}})
        self.assertEqual([r['cve'] for r in fallos.outcome(102, since + 1)['nuevos']], ['CVE-7'])


class Counting(Case):
    def test_one_flaw_in_several_packages_counts_once_and_only_when_all_are_gone(self):
        flaws = [('libc6', 'CVE-1', 'HIGH', '2'), ('libcbin', 'CVE-1', 'HIGH', '2')]
        self.look({WEB: ('a', scan(dict(libc6='1', libcbin='1'), flaws))})
        self.look({WEB: ('b', scan(dict(libc6='2', libcbin='1'), flaws[1:]))})
        self.assertEqual(fallos.outcome(102, 0)['resueltos'], [])
        self.look({WEB: ('b', scan(dict(libc6='2', libcbin='2')))})
        solved = fallos.outcome(102, 0)['resueltos']
        self.assertEqual([(r['cve'], r['componente']) for r in solved], [('CVE-1', WEB)])

    def test_the_first_look_does_not_claim_anything_new(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '')]))})
        self.assertEqual(fallos.outcome(102, 0)['nuevos'], [])
        self.assertTrue(fallos.records(102)[f'{WEB}|zlib|CVE-1']['desde_antes'])

    def test_old_solved_records_are_forgotten_after_more_than_a_year(self):
        self.look({WEB: ('a', scan(dict(zlib='1'), [('zlib', 'CVE-1', 'HIGH', '')]))})
        self.look({WEB: ('b', scan(dict(zlib='2')))})
        self.look({WEB: ('b', scan(dict(zlib='2')))}, after=390 * DAY)
        self.assertEqual(len(fallos.records(102)), 1)
        self.look({WEB: ('b', scan(dict(zlib='2')))}, after=20 * DAY)
        self.assertEqual(fallos.records(102), {})


if __name__ == '__main__':
    unittest.main()
