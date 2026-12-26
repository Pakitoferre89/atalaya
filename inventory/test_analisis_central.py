import contextlib
import gzip
import inspect
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

os.environ['ATALAYA_CONFIG'] = str(Path(__file__).with_name('config-pruebas.json'))
spec = importlib.util.spec_from_file_location(
    'central', Path(__file__).with_name('analisis-central.py'))
central = importlib.util.module_from_spec(spec)
spec.loader.exec_module(central)
OWN = tempfile.TemporaryDirectory()             # ninguna prueba escribe en el /var/lib de verdad
unittest.addModuleCleanup(OWN.cleanup)
os.environ['ATALAYA_DATOS'] = OWN.name
central.STATE = OWN.name + '/estado.json'
import politicas
from simulador import sitio


def private(test):
    """Historial y bloqueos en una carpeta de usar y tirar, y sin esperas."""
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    for patcher in (mock.patch.dict(os.environ, ATALAYA_DATOS=folder.name), mock.patch('time.sleep'),
                    mock.patch.object(central, 'STATE', folder.name + '/estado.json')):
        patcher.start()
        test.addCleanup(patcher.stop)


class Gentle(unittest.TestCase):
    def test_the_units_ask_to_yield(self):
        units = central.units('/root/analisis-central.py')
        for name in ('analisis-cve', 'analisis-cve-parches', 'analisis-cve-nuevos'):
            self.assertIn('Nice=10', units[name + '.service'])
            self.assertIn('IOSchedulingClass=best-effort', units[name + '.service'])
            self.assertIn('IOSchedulingPriority=7', units[name + '.service'])

    def test_the_heavy_jobs_wait_for_a_calm_node(self):
        asked = []

        def calm(limit, wait):
            asked.append((limit, wait))
            return False
        for action in ('analizar', 'parchear'):
            self.assertFalse(central.ready(action, calm=calm), action)
        self.assertEqual(asked[0], (5.0, 5400))

    def test_the_rest_does_not_wait(self):
        for action in ('revisar', 'vigilar', 'programar'):
            self.assertTrue(central.ready(action, calm=lambda *args: False), action)

    def test_a_calm_node_starts_at_once(self):
        self.assertTrue(central.ready('parchear', calm=lambda *args: True))


class FakeIntel:
    def __init__(self, kev=None, epss=None, fixes=()):
        self._kev, self._epss, self.fixes, self.asked = kev, epss, set(fixes), []

    def kev(self):
        return self._kev

    def epss(self):
        return self._epss

    def other_source(self, cves):
        self.asked.append(sorted(cves))
        return self.fixes & set(cves)


def finding(cve, level='alta', fixed='—', source='Trivy / web'):
    return dict(paquete='p', version='1', corregida=fixed, cve=cve, prioridad=level, fuente=source)


class Intelligence(unittest.TestCase):
    def rows(self, findings, intel, age=5, targets=('web', 'Paquetes del CT')):
        found = central.intelligence(findings, list(targets), intel, age)
        return {(r['objetivo'], r['tipo']): r['total'] for r in found if r.get('inteligencia')}

    def detail(self, findings, intel, targets=('web', 'Paquetes del CT')):
        found = central.intelligence(findings, list(targets), intel, 5)
        return [r for r in found if r.get('inteligencia_cve')]

    def test_what_is_exploited_is_counted_by_target(self):
        found = self.rows([finding('CVE-2024-0001'), finding('CVE-2024-0002', source='Trivy / Paquetes del CT')],
                          FakeIntel(kev={'CVE-2024-0001'}, epss={}))
        self.assertEqual(found[('web', 'explotado')], 1)
        self.assertEqual(found[('Paquetes del CT', 'explotado')], 0)

    def test_probable_means_ten_percent_or_more(self):
        found = self.rows([finding('CVE-2024-0001'), finding('CVE-2024-0002')],
                          FakeIntel(kev=set(), epss={'CVE-2024-0001': 0.10, 'CVE-2024-0002': 0.09}))
        self.assertEqual(found[('web', 'epss_alto')], 1)

    def test_other_source_only_looks_at_serious_ones_without_a_fix(self):
        intel = FakeIntel(kev=set(), epss={}, fixes={'CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003'})
        found = self.rows([finding('CVE-2024-0001'),                          # alta sin arreglo
                           finding('CVE-2024-0002', fixed='1.2'),             # ya tiene
                           finding('CVE-2024-0003', level='media')], intel)   # no grave
        self.assertEqual(intel.asked, [['CVE-2024-0001']])
        self.assertEqual(found[('web', 'otra_fuente')], 1)

    def test_a_source_without_data_gives_no_rows_instead_of_zeros(self):
        found = self.rows([finding('CVE-2024-0001')], FakeIntel(kev=None, epss=None))
        self.assertNotIn(('web', 'explotado'), found)
        self.assertNotIn(('web', 'epss_alto'), found)

    def test_the_age_of_the_database_is_reported_once(self):
        found = self.rows([], FakeIntel(kev=set(), epss={}), age=30)
        self.assertEqual(found[('Trivy', 'bd_horas')], 30)
        self.assertNotIn(('Trivy', 'bd_horas'), self.rows([], FakeIntel(kev=set(), epss={}), age=None))

    def test_the_rows_are_not_confused_with_totals_or_components(self):
        rows = central.intelligence([finding('CVE-2024-0001')], ['web'],
                                    FakeIntel(kev={'CVE-2024-0001'}, epss={}), 1)
        for row in rows:
            self.assertTrue(row.get('inteligencia') or row.get('inteligencia_cve'))
            self.assertNotIn('resumen', row)
            self.assertEqual(row['origen'], central.MARK)

    def test_every_counted_cve_is_also_listed_with_its_data(self):
        found = self.detail([finding('CVE-2024-0001'), finding('CVE-2024-0002'),
                             finding('CVE-2024-0003', source='Trivy / Paquetes del CT')],
                            FakeIntel(kev={'CVE-2024-0001'}, epss={'CVE-2024-0002': 0.234,
                                                                   'CVE-2024-0003': 0.5}))
        by = {(r['tipo'], r['cve']): r for r in found}
        self.assertEqual(set(by), {('explotado', 'CVE-2024-0001'), ('epss_alto', 'CVE-2024-0002'),
                                   ('epss_alto', 'CVE-2024-0003')})
        row = by[('epss_alto', 'CVE-2024-0002')]
        self.assertEqual((row['objetivo'], row['paquete'], row['version'], row['epss']),
                         ('web', 'p', '1', 23))
        self.assertEqual(by[('epss_alto', 'CVE-2024-0003')]['objetivo'], 'Paquetes del CT')
        self.assertNotIn('total', row)
        self.assertNotIn('inteligencia', row)

    def test_the_list_matches_the_counts(self):
        findings = [finding('CVE-2024-0001'), finding('CVE-2024-0002'), finding('CVE-2024-0003')]
        intel = FakeIntel(kev={'CVE-2024-0001', 'CVE-2024-0002'}, epss={}, fixes={'CVE-2024-0003'})
        counts = self.rows(findings, intel)
        listed = self.detail(findings, FakeIntel(kev={'CVE-2024-0001', 'CVE-2024-0002'}, epss={},
                                                 fixes={'CVE-2024-0003'}))
        for kind in ('explotado', 'otra_fuente'):
            self.assertEqual(counts[('web', kind)],
                             len([r for r in listed if r['tipo'] == kind and r['objetivo'] == 'web']))

    def test_a_source_without_data_lists_nothing(self):
        self.assertEqual(self.detail([finding('CVE-2024-0001')], FakeIntel(kev=None, epss=None)), [])

    def test_the_list_is_cut_per_kind(self):
        many = [finding(f'CVE-2024-{n:04d}') for n in range(1000, 1000 + central.DETAIL_MAX + 40)]
        found = self.detail(many, FakeIntel(kev={f['cve'] for f in many}, epss={}))
        self.assertEqual(len(found), central.DETAIL_MAX)

    def test_the_most_likely_come_first_when_it_is_cut(self):
        many = [finding(f'CVE-2024-{n:04d}') for n in range(1000, 1000 + central.DETAIL_MAX + 5)]
        scores = {f['cve']: 0.2 for f in many}
        scores['CVE-2024-1000'] = 0.99
        found = self.detail(many, FakeIntel(kev=set(), epss=scores))
        self.assertIn('CVE-2024-1000', [r['cve'] for r in found])

    def test_they_stay_at_the_top_when_the_list_is_cut(self):
        rows = [dict(nombre=f'c{n}', dependencia='x', version='1', origen=central.MARK)
                for n in range(300)]
        rows.append(dict(nombre='Inteligencia CVE', inteligencia=True, objetivo='web', tipo='explotado',
                         total=1, origen=central.MARK))
        rows.append(dict(nombre='Inteligencia CVE', inteligencia_cve=True, objetivo='web',
                         tipo='explotado', cve='CVE-2024-0001', origen=central.MARK))
        kept, _ = central.limit(rows, [])
        self.assertEqual([r.get('inteligencia') or r.get('inteligencia_cve') for r in kept
                          if r['nombre'] == 'Inteligencia CVE'], [True, True])

    def test_a_failure_never_stops_the_analysis(self):
        class Broken:
            def intelligence(self):
                raise RuntimeError('sin red')
        self.assertEqual(central.enrich(Broken(), [], ['web']), [])
        self.assertEqual(central.enrich(object(), [], ['web']), [])


def report(packages=(), vulns=(), family='debian'):
    return {
        'Metadata': {'OS': {'Family': family}},
        'Results': [{
            'Packages': [{'Name': n, 'Version': v} for n, v in packages],
            'Vulnerabilities': [
                {'PkgName': n, 'InstalledVersion': '1', 'VulnerabilityID': c, 'Severity': s}
                for n, c, s in vulns],
        }],
    }


class Parsing(unittest.TestCase):
    def test_findings_keep_severity_and_source(self):
        _, findings = central.parse(report([('openssl', '1')], [('openssl', 'CVE-1', 'HIGH')]), 'web')
        self.assertEqual(findings, [dict(paquete='openssl', version='1', corregida='—', cve='CVE-1',
                                         prioridad='alta', fuente='Trivy / web')])

    def test_packages_are_marked_as_generated(self):
        rows, _ = central.parse(report([('openssl', '1')]), 'web')
        self.assertEqual(rows, [dict(nombre='web', dependencia='openssl', version='1',
                                     declarada='—', origen='analisis-central')])


class Limits(unittest.TestCase):
    def test_worst_findings_survive_the_cap(self):
        findings = [dict(paquete=f'p{i}', version='1', corregida='—', cve=f'C{i}',
                         prioridad='baja', fuente='Trivy / a') for i in range(300)]
        findings.append(dict(paquete='x', version='1', corregida='—', cve='WORST',
                             prioridad='critica', fuente='Trivy / a'))
        _, kept = central.limit([], findings)
        self.assertEqual((len(kept), kept[0]['cve']), (300, 'WORST'))

    def test_an_exploited_cve_survives_the_cap_even_without_a_fix(self):
        findings = [aviso(f'C{i}', paquete=f'p{i}', prioridad='critica', corregida='2')
                    for i in range(350)]
        findings.append(aviso('CVE-KEV', paquete='ssh', prioridad='media'))
        rows = [dict(nombre='Inteligencia CVE', inteligencia_cve=True, tipo='explotado',
                     cve='CVE-KEV', objetivo='a', origen='analisis-central')]
        _, kept = central.limit(rows, findings)
        self.assertEqual((len(kept), kept[0]['cve']), (300, 'CVE-KEV'))

    def test_vulnerable_packages_survive_the_cap(self):
        rows = [dict(nombre='a', dependencia=f'p{i}', version='1', declarada='—',
                     origen='analisis-central') for i in range(250)]
        findings = [dict(paquete='p249', version='1', corregida='—', cve='C', prioridad='alta',
                         fuente='Trivy / a')]
        kept, _ = central.limit(rows, findings)
        self.assertEqual((len(kept), kept[0]['dependencia']), (200, 'p249'))


    def test_manual_entries_survive_the_cap(self):
        rows = [dict(nombre='a', dependencia=f'p{i}', version='1', declarada='—',
                     origen='analisis-central') for i in range(250)]
        manual = dict(nombre='mi-app', dependencia='flask', version='2')
        kept, _ = central.limit(rows + [manual], [])
        self.assertIn(manual, kept)

    def test_debian_versions_include_epoch_and_revision(self):
        pkg = {'Name': 'a', 'Version': '9.6p1', 'Release': '3ubuntu13', 'Epoch': 1}
        rows, _ = central.parse({'Results': [{'Packages': [pkg]}]}, 'x')
        self.assertEqual(rows[0]['version'], '1:9.6p1-3ubuntu13')


def aviso(cve, fuente='Trivy / a', paquete='p', prioridad='alta', corregida='—', version='1'):
    return dict(paquete=paquete, version=version, corregida=corregida, cve=cve,
                prioridad=prioridad, fuente=fuente)


class Ordering(unittest.TestCase):
    def test_fixable_goes_first_within_the_same_severity(self):
        _, kept = central.limit([], [aviso('sin'), aviso('con', corregida='2'),
                                     aviso('grave', prioridad='critica')])
        self.assertEqual([f['cve'] for f in kept], ['grave', 'con', 'sin'])

    def test_a_noisy_source_does_not_hide_the_others(self):
        system = [aviso(f'S{i}', fuente='Trivy / Paquetes del CT') for i in range(400)]
        image = [aviso(f'I{i}', fuente='Trivy / gateway') for i in range(20)]
        _, kept = central.limit([], system + image)
        self.assertEqual(sum(f['fuente'] == 'Trivy / gateway' for f in kept), 20)

    def test_same_cve_in_sibling_packages_is_one_row(self):
        _, kept = central.limit([], [aviso('C', paquete=p) for p in ('libkrb5-3', 'libk5crypto3')])
        self.assertEqual([f['paquete'] for f in kept], ['libkrb5-3 (+1)'])

    def test_grouped_siblings_still_count_as_vulnerable_components(self):
        rows = [dict(nombre='a', dependencia=f'x{i}', version='1', declarada='—',
                     origen='analisis-central') for i in range(250)]
        rows += [dict(nombre='a', dependencia=n, version='1', declarada='—',
                      origen='analisis-central') for n in ('uno', 'dos')]
        kept, _ = central.limit(rows, [aviso('C', paquete=p) for p in ('uno', 'dos')])
        self.assertEqual({r['dependencia'] for r in kept[:2]}, {'uno', 'dos'})


class Merge(unittest.TestCase):
    def test_manual_entries_are_kept_and_old_scans_replaced(self):
        old_apps = [
            dict(nombre='mi-app', dependencia='flask', version='2'),
            dict(nombre='borrado', dependencia='x', version='1', origen='analisis-central'),
            dict(nombre='Paquetes del CT', dependencia='openssl', version='old'),
            dict(nombre='web', dependencia='piloto', version='old'),
        ]
        new_apps = [dict(nombre='web', dependencia='nuevo', version='1', origen='analisis-central')]
        self.assertEqual(central.merge_apps(old_apps, new_apps, {'web'}), [old_apps[0], new_apps[0]])

    def test_manual_advisories_are_kept_and_old_trivy_ones_replaced(self):
        old = [dict(cve='M', fuente='boletín'), dict(cve='O', fuente='Trivy / web')]
        new = [dict(cve='N', fuente='Trivy / web')]
        self.assertEqual(central.merge_findings(old, new), [old[0], new[0]])


class Apart(unittest.TestCase):
    def setUp(self):
        private(self)


class FakeNode:
    """Sustituye a pct: es la única frontera externa."""
    def __init__(self, fail_image=False, docker=True, family='debian'):
        self.fail_image, self.docker, self.family = fail_image, docker, family
        self.written = {}
        self.removed = []

    def read(self, ct, path):
        return self.written.get((ct, path), {'/etc/os-release': 'ID=debian\n',
                                             '/var/lib/dpkg/status': 'Package: openssl\n'}.get(path))

    def write(self, ct, path, text):
        self.written[ct, path] = text

    def containers(self, ct):
        return [('web', 'sha256:abc', 1000)] if self.docker else []

    def databases_listing(self, ct):
        return {}

    def apt_candidates(self, ct, names):
        return {'openssl': ('1', '2')}

    def scan_system(self, ct, files):
        return report([('openssl', '1')], family=self.family)

    def scan_image(self, ct, image, size):
        if self.fail_image:
            raise RuntimeError('sin espacio')
        return report([('node', '1')], [('node', 'CVE-9', 'HIGH')])

    def send(self, ct):
        pass

    def scanner(self):
        return dict(version='0.77.0', base='lunes')

    def written_at(self, ct, path):
        return '1000.5'

    def rescan(self, raw):
        return set()

    def scan_programs(self, ct):
        return None, []

    def stopped(self, ct):
        return []

    def refresh(self, ct):
        self.removed.append(('refresh', ct))

    def patch_status(self, ct):
        return getattr(self, 'patched', None)

    def history(self, ct):
        return getattr(self, 'saved', {})

    def save_history(self, ct, data):
        self.saved = data


class Analysis(Apart):
    def test_publishes_system_and_image_results(self):
        node = FakeNode()
        central.analyze(node, 107)
        apps = json.loads(node.written[107, '/etc/infra/aplicaciones.json'])
        avisos = json.loads(node.written[107, '/etc/infra/avisos.json'])
        self.assertEqual({(a['nombre'], a['dependencia'], a['declarada']) for a in apps if not a.get('resumen')},
                         {('Paquetes del CT', 'openssl', '2'), ('web', 'node', '—')})
        self.assertEqual([a['cve'] for a in avisos], ['CVE-9'])

    def test_failed_image_publishes_nothing(self):
        node = FakeNode(fail_image=True)
        with self.assertRaises(RuntimeError):
            central.analyze(node, 107)
        self.assertEqual(node.written, {})

    def test_unrecognised_system_is_not_reported_as_clean(self):
        node = FakeNode(family='none', docker=False)
        with self.assertRaises(RuntimeError):
            central.analyze(node, 100)
        self.assertEqual(node.written, {})

    def test_previous_files_are_backed_up(self):
        node = FakeNode(docker=False)
        node.written[100, '/etc/infra/avisos.json'] = '[]'
        central.analyze(node, 100)
        self.assertEqual(node.written[100, '/etc/infra/avisos.json.previo'], '[]')


class Whole(Apart):
    """Lo que se guarda en el nodo es todo; el recorte es solo para el panel."""
    def test_the_panel_gets_three_hundred_and_the_node_keeps_them_all(self):
        class Many(FakeNode):
            def scan_image(self, ct, image, size):
                return report([(f'p{n}', '1') for n in range(500)], [(f'p{n}', f'CVE-{n}', 'HIGH') for n in range(500)])

        node = Many()
        central.analyze(node, 107)
        self.assertEqual(len(json.loads(node.written[107, central.FINDINGS])), 300)
        self.assertEqual(len(central.fallos.read(107)['fallos']), 500)
        self.assertEqual(central.fallos.read(107)['cobertura']['web']['imagen'], 'sha256:abc')

    def test_programs_that_cannot_be_read_today_are_not_clean_in_the_panel(self):
        class Manual(FakeNode):
            broken = False

            def scan_programs(self, ct):
                if self.broken:
                    raise RuntimeError('sin espacio')
                return report([('requests', '1')], [('requests', 'CVE-P', 'CRITICAL')]), []

        node = Manual(docker=False)
        central.analyze(node, 103)
        node.broken = True
        central.analyze(node, 103)
        self.assertEqual([a['cve'] for a in json.loads(node.written[103, central.FINDINGS])], ['CVE-P'])
        totals = {(a['objetivo'], a['prioridad']): a['total'] for a in json.loads(node.written[103, central.APPS])
                  if a.get('resumen') and a['corregible'] == 'no'}
        self.assertEqual(totals['Programas a mano', 'critica'], 1)

    def test_without_knowing_the_database_nothing_is_published(self):
        class Lost(FakeNode):
            def scanner(self):
                raise RuntimeError('trivy no contesta')

        node = Lost()
        with self.assertRaises(RuntimeError):
            central.analyze(node, 107)
        self.assertEqual((node.written, central.fallos.read(107)), ({}, None))

    def test_the_panel_the_ledger_and_telegram_count_the_same(self):
        class Twice(FakeNode):
            def scan_image(self, ct, image, size):
                return report([('lib', '1'), ('lib', '2'), ('lib-dev', '1')], [
                    ('lib', 'CVE-1', 'HIGH'), ('lib-dev', 'CVE-1', 'CRITICAL'), ('lib', 'CVE-2', 'HIGH')])

        node = Twice()
        central.analyze(node, 107)
        totals = [a for a in json.loads(node.written[107, central.APPS]) if a.get('resumen')]
        panel = {level: sum(a['total'] for a in totals if a['prioridad'] == level) for level in ('critica', 'alta')}
        ledger = central.fallos.once(central.fallos.active(107))
        self.assertEqual(panel, {level: sum(r['prioridad'] == level for r in ledger) for level in panel})
        self.assertIn('Quedan ' + central.sincronia.levels(ledger) + '.', central.sincronia.verdict(107, 0))
        parts = {name: sum(a['total'] for a in totals if a['objetivo'] == name) for name in {a['objetivo'] for a in totals}}
        self.assertEqual(sum(parts.values()), len(ledger))          # el total es la suma de sus partes

    def test_a_cve_in_two_versions_of_a_package_is_one_flaw(self):
        rows = central.summary([aviso('C', version='1', corregida='—', fuente='Trivy / web'),
                                aviso('C', version='2', corregida='3', fuente='Trivy / web')], ['web'])
        self.assertEqual([(r['corregible'], r['total']) for r in rows if r['total']], [('si', 1)])

    def test_who_fixed_it_comes_from_the_journal(self):
        node = FakeNode()
        central.analyze(node, 107)
        op = central.historial.Journal().begin(107, 'desplegar', 'programada')
        op.finish('hecho')
        node.scan_image = lambda ct, image, size: report([('node', '2')])
        central.analyze(node, 107)
        record, = central.fallos.records(107).values()
        self.assertEqual((record['estado'], record['quien'], record['operacion']), ('corregido', 'programada', op.id))


class OrphanNode(central.Node):
    """Un contenedor en marcha cuya imagen ya se borró (caso real del CT 108)."""
    def run(self, ct, *args, input=None, timeout=120):
        if args[0] == 'sh':
            return '/usr/bin/docker\n'
        if args[:2] == ('docker', 'ps'):
            return 'c1\n'
        if args[:3] == ('docker', 'image', 'inspect'):
            raise RuntimeError(f'CT {ct}: docker falló: Error response from daemon: No such image: sha256:d93')
        if '--size' in args:
            return '5000\n'
        return json.dumps([{'Id': 'c1', 'Name': '/reservas', 'Image': 'sha256:d93'}])


class Orphans(unittest.TestCase):
    def test_container_without_image_is_scanned_from_its_filesystem(self):
        self.assertEqual(OrphanNode().containers(108), [('reservas', 'contenedor:c1', 5000)])


class Review(unittest.TestCase):
    def test_one_broken_ct_does_not_stop_the_review(self):
        class Broken(FakeNode):
            def run(self, *args, **kwargs):
                return ''

            def free(self):
                return 10 ** 9

            def containers(self, ct):
                if ct == 108:
                    raise RuntimeError('docker falló')
                return []

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            central.review(Broken(), [(108, 'reservas'), (109, 'quiniela')])
        self.assertIn('CT 109', out.getvalue())
        self.assertIn('docker falló', out.getvalue())


class Totals(Apart):
    def test_totals_count_every_cve_before_the_cap(self):
        findings = [aviso(f'C{i}', fuente='Trivy / web') for i in range(500)]
        rows = central.summary(findings, ['web'])
        count = {(r['prioridad'], r['corregible']): r['total'] for r in rows}
        self.assertEqual(count[('alta', 'no')], 500)

    def test_clean_targets_report_zero(self):
        rows = central.summary([], ['web'])
        self.assertEqual({r['total'] for r in rows}, {0})
        self.assertEqual(len(rows), 10)

    def test_siblings_count_once(self):
        rows = central.summary([aviso('C', paquete=p, fuente='Trivy / web', corregida='2')
                                for p in ('a', 'b')], ['web'])
        self.assertEqual(sum(r['total'] for r in rows), 1)

    def test_published_data_includes_totals_first(self):
        node = FakeNode()
        central.analyze(node, 107)
        apps = json.loads(node.written[107, '/etc/infra/aplicaciones.json'])
        self.assertTrue(apps[0]['resumen'])
        self.assertEqual({a['objetivo'] for a in apps if a.get('resumen')},
                         {'Paquetes del CT', 'web'})


class Timer(unittest.TestCase):
    def test_timer_runs_the_analysis_daily(self):
        units = central.units('/root/analisis-central.py')
        self.assertIn('ExecStart=/usr/bin/python3 /root/analisis-central.py analizar\n',
                      units['analisis-cve.service'])
        self.assertIn('OnCalendar=*-*-* 06:00', units['analisis-cve.timer'])


class Programs(Apart):
    """Programas instalados a mano, fuera de apt y de Docker."""
    def node(self):
        class Manual(FakeNode):
            def scan_programs(self, ct):
                data = report([('requests', '1')], [('requests', 'CVE-P', 'CRITICAL')])
                data['Results'][0]['Target'] = 'usr/local/bin/app'
                return data, ['/usr/local/bin/app', '/opt/raro']

            def stopped(self, ct):
                return ['viejo']

        node = Manual(docker=False)
        central.analyze(node, 103)
        return (json.loads(node.written[103, central.APPS]),
                json.loads(node.written[103, central.FINDINGS]))

    def test_their_vulnerabilities_are_published_and_counted(self):
        apps, avisos = self.node()
        self.assertEqual(avisos[0]['fuente'], 'Trivy / Programas a mano')
        self.assertIn('Programas a mano', {a.get('objetivo') for a in apps})

    def test_what_cannot_be_checked_is_listed_not_hidden(self):
        apps, _ = self.node()
        unwatched = {a['dependencia']: a['declarada'] for a in apps if a['nombre'] == 'Sin vigilar'}
        self.assertEqual(set(unwatched), {'/opt/raro', 'viejo'})

    def test_a_failed_program_scan_still_publishes_the_rest(self):
        class Broken(FakeNode):
            def scan_programs(self, ct):
                raise RuntimeError('sin espacio')

        node = Broken(docker=False)
        central.analyze(node, 103)
        apps = json.loads(node.written[103, central.APPS])
        self.assertIn('sin espacio', ' '.join(a.get('declarada', '') for a in apps))


class Watch(unittest.TestCase):
    def test_only_new_or_changed_machines_are_analysed(self):
        before = {'107': ['a@1'], '108': ['b@1']}
        now = {107: ['a@1'], 108: ['b@2'], 111: []}
        self.assertEqual(central.changed(before, now), [108, 111])

    def test_excluded_and_unsuitable_machines_are_not_installed(self):
        private(self)
        installed = []

        class Node:
            def pct(self, *args):
                return 'rootfs: local-lvm:vm-1-disk-0,size=8G\n'

            def host(self, *args):
                return sitio(args)

            def unmanaged(self):
                return [(111, 'nuevo'), (112, 'vetado'), (113, 'raro')]

            def install(self, ct):
                if ct == 113:
                    raise RuntimeError('sin IP')
                installed.append(ct)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            central.enrol(Node(), {112})
        self.assertEqual(installed, [111])
        self.assertIn('113', out.getvalue())

    class House(central.Node):
        """Un nodo con Monitoring, un equipo con agente y otro sin él."""

        def __init__(self, *keys):
            self.keys = set(keys)

        def run(self, ct, *args, **more):
            return 'si\n' if ct in self.keys and 'test -s /etc/infra/key' in args[-1] else ''

    def listing(self):
        return mock.patch.object(central.subprocess, 'check_output', return_value=(
            f'VMID Status Lock Name\n{central.MONITOR} running vigia\n108 running club\n109 running liga\n'))

    def test_monitoring_gets_its_agent_like_the_rest(self):
        with self.listing():
            self.assertEqual(self.House(108).unmanaged(), [(central.MONITOR, 'vigia'), (109, 'liga')])
            self.assertEqual(self.House(108, 109, central.MONITOR).unmanaged(), [])

    def test_monitoring_is_analysed_once_it_has_an_agent(self):
        with self.listing():
            self.assertEqual(self.House(108).watched(), [(108, 'club')])
            self.assertEqual(self.House(108, central.MONITOR).watched(),
                             [(108, 'club'), (central.MONITOR, 'vigia')])

    def test_having_an_agent_does_not_change_when_monitoring_is_patched(self):
        with self.listing():
            self.assertEqual(self.House(108, central.MONITOR).eligible(), [(108, 'club')])

    def test_the_agent_installer_accepts_monitoring_itself(self):
        done = []
        installer = types.SimpleNamespace(
            npm=lambda i: False, ipv4=lambda i: '192.168.1.5', handle=lambda i, op: done.append(
                (i, op, installer.compatible(i), installer.M)))
        installer.compatible = lambda i: i != installer.M
        with self.listing(), mock.patch.object(central, 'load_installer', return_value=installer):
            central.Node().install(central.MONITOR)
        self.assertEqual(done, [(str(central.MONITOR), 'alta', True, str(central.MONITOR))])

    def test_copying_a_big_machine_has_all_the_time_it_needs(self):
        """Cortarla deja la copia en marcha y el equipo con candado: 55 GB tardaron más de 15 minutos."""
        done = mock.Mock(returncode=0, stdout='', stderr='')
        with mock.patch.object(central.subprocess, 'run', return_value=done) as run:
            node = central.Node()
            with central.politicas.grant(112):
                node.pct('clone', '112', '113')
            node.pct('status', '112')
        self.assertEqual([call.kwargs['timeout'] for call in run.call_args_list], [3 * 3600, 900])

    def test_the_policy_lets_monitoring_have_an_agent(self):
        private(self)
        node = types.SimpleNamespace(pct=lambda *a: 'rootfs: local-lvm:vm-1-disk-0,size=8G\n',
                                     host=lambda *a: sitio(a))
        with mock.patch.dict(central.CFG, parchear_monitoring=False):
            policy = central.rules(node)
            self.assertIsNone(policy.decide(central.MONITOR, 'alta', 'noche'))
            self.assertEqual(policy.decide(central.MONITOR, 'parches', 'noche').code, 'monitoring')

    def test_exclusions_accept_comments(self):
        self.assertEqual(central.excluded('# fijos\n104\n105 # viejo\n\n'), {104, 105})

    def test_the_real_installer_can_be_reused(self):
        installer = central.load_installer(central.beside(central.AGENT_MENU))
        for name in ('handle', 'compatible', 'ipv4', 'npm', 'exists'):
            self.assertTrue(callable(getattr(installer, name)), name)

    def test_new_things_are_checked_every_hour(self):
        units = central.units('/root/analisis-central.py')
        self.assertIn('analisis-central.py vigilar\n', units['analisis-cve-nuevos.service'])
        self.assertIn('OnCalendar=hourly', units['analisis-cve-nuevos.timer'])


@unittest.skipUnless(shutil.which('sh'), 'sin sh')
class Listing(unittest.TestCase):
    def test_a_script_that_is_not_a_binary_does_not_fail_the_scan(self):
        """Caso real del CT 101: el último candidato no era ELF y sh salía con 1."""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp, 'guion')
            script.write_bytes(b'#!/bin/sh\n' + b'#' * 200000)
            script.chmod(0o755)
            listing = central.LISTING.replace('/opt /usr/local /srv /app', Path(tmp).as_posix())
            done = subprocess.run(['sh', '-c', listing], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout), (0, ''))


class History(unittest.TestCase):
    """Qué se ha actualizado entre un análisis y el siguiente."""
    def run_twice(self, fail=False):
        class Upgraded(FakeNode):
            version = '1'

            def scan_image(self, ct, image, size):
                return report([('node', self.version)])

        node = Upgraded()
        central.analyze(node, 107)
        first = json.loads(node.written[107, central.APPS])
        node.version, node.fail_image = '2', fail
        central.analyze(node, 107)
        return node, first, json.loads(node.written[107, central.APPS])

    def test_an_upgrade_is_listed_with_before_and_after(self):
        _, first, second = self.run_twice()
        self.assertEqual([r for r in first if r['nombre'] == 'Cambio'], [])
        change = [r for r in second if r['nombre'] == 'Cambio']
        self.assertEqual([(r['dependencia'], r['version']) for r in change], [('web · node', '1 → 2')])
        self.assertRegex(change[0]['declarada'], r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$')

    def test_the_change_stays_in_later_runs(self):
        node, _, _ = self.run_twice()
        central.analyze(node, 107)
        apps = json.loads(node.written[107, central.APPS])
        self.assertEqual(len([r for r in apps if r['nombre'] == 'Cambio']), 1)

    def test_new_containers_are_not_reported_as_upgrades(self):
        self.assertEqual(central.diff({}, {'web': {'node': '1'}}, '2026-12-19'), [])


class Cleanup(unittest.TestCase):
    def test_a_failed_cleanup_does_not_discard_the_scan(self):
        class Node(central.Node):
            def run(self, ct, *args, **kwargs):
                raise RuntimeError('rm falló')

        with contextlib.redirect_stderr(io.StringIO()) as err:
            Node().cleanup('/var/tmp/analisis.abc')
        self.assertIn('/var/tmp/analisis.abc', err.getvalue())


class Listing_backups(unittest.TestCase):
    def test_the_backup_adguard_keeps_of_itself_is_not_scanned(self):
        self.assertEqual(central.LISTING.count("! -path '*/agh-backup/*'"), 2)


class Export(unittest.TestCase):
    def run_export(self, code, path):
        real = central.subprocess.Popen

        def popen(argv, **options):
            return real([sys.executable, '-c', code], **options)
        with mock.patch.object(central.subprocess, 'Popen', popen):
            central.Node().export(102, ['docker', 'exec', 'db'], path)

    def test_the_output_is_kept_compressed_and_only_the_last_three(self):
        with tempfile.TemporaryDirectory() as folder:
            for day in range(5):
                path = Path(folder) / f'tienda.db.2026122{day}040000.sql.gz'
                self.run_export('print("-- volcado")', path)
            kept = sorted(p.name for p in Path(folder).iterdir())
            self.assertEqual(len(kept), 3)
            self.assertIn(b'volcado', gzip.decompress((Path(folder) / kept[-1]).read_bytes()))

    def test_a_sqlite_copy_is_pruned_the_same_way_and_leaves_other_series_alone(self):
        with tempfile.TemporaryDirectory() as folder:
            other = Path(folder) / 'club.web.20261201040000.sql.gz'
            other.write_bytes(b'x')
            for day in range(5):
                self.run_export('print("datos")', Path(folder) / f'club.liga.db.2026122{day}040000.db.gz')
            kept = sorted(p.name for p in Path(folder).iterdir())
            self.assertEqual(kept, ['club.liga.db.20261222040000.db.gz',
                                    'club.liga.db.20261223040000.db.gz',
                                    'club.liga.db.20261224040000.db.gz', other.name])

    def test_a_failed_or_empty_dump_leaves_no_file(self):
        with tempfile.TemporaryDirectory() as folder:
            for code in ('import sys; print("a medias"); sys.exit(1)', 'pass'):
                with self.assertRaises(RuntimeError):
                    self.run_export(code, Path(folder) / 'tienda.db.20261222040000.sql.gz')
            self.assertEqual(list(Path(folder).iterdir()), [])


class TrivyCache(unittest.TestCase):
    def test_scans_use_the_database_whose_age_is_reported(self):
        ran = []

        class Node(central.Node):
            def run(self, ct, *args, **kwargs):
                ran.append(args)
                return '{}'

        Node().trivy('rootfs', '/x')
        args = list(ran[0])
        folder = args[args.index('--cache-dir') + 1]
        self.assertEqual(central.inteligencia.TRIVY_DB, folder + '/db/metadata.json')


class Refresh(unittest.TestCase):
    def test_package_lists_are_refreshed_before_measuring(self):
        node = FakeNode(docker=False)
        central.analyze(node, 100)
        self.assertIn(('refresh', 100), node.removed)

    def test_a_refresh_failure_does_not_stop_the_analysis(self):
        class Offline(FakeNode):
            def refresh(self, ct):
                raise RuntimeError('sin red')

        node = Offline(docker=False)
        central.analyze(node, 100)
        self.assertIn((100, central.APPS), node.written)


SIMULATION = """Inst openssl [1] (2 Debian-Security:13/stable-security [amd64])
Inst vim [1] (2 Debian:13.1/stable [amd64])
Inst libc6 [1] (2 Ubuntu:24.04/noble-security, Ubuntu:24.04/noble-updates [amd64])
Inst tzdata [1] (2 Debian:13.8/stable, Debian:stable-updates [all])
Inst docker-ce [1] (2 Docker CE:trixie [amd64])
Inst nodejs [1] (2 Node Source:nodistro [amd64])
Inst curl [1] (2 Debian Backports:13/stable-backports [amd64])
Inst snapd [1] (2 Ubuntu:24.04/noble-updates [amd64])
Conf openssl (2 Debian-Security:13/stable-security [amd64])
"""


class PatchNode:
    def databases_listing(self, ct):
        return {}

    def pct(self, *args):
        return 'rootfs: local-lvm:vm-1-disk-0,size=8G\n'

    def host(self, *args):
        return sitio(args)

    def remove(self, ct, name):
        pass

    def __init__(self, after=None, snapshot=True, free=2000, install=True, old_libs=False, restored=None):
        good = ({'x.service'}, {'web'}, {'80'})
        self.states, self.old_libs = [good, after or good, restored or good], old_libs
        self.can_snapshot, self.free, self.install_ok = snapshot, free, install
        self.calls, self.saved = [], None
        self.expired = []

    def expire(self, ct):
        self.expired.append(ct)

    def refresh(self, ct):
        pass

    def simulation(self, ct):
        return SIMULATION

    def free_mb(self, ct):
        return self.free

    def health(self, ct):
        # antes, después y tras deshacer: cada uno se repite mientras se espera
        done = 2 if 'rollback' in self.calls else int(any('install' in c for c in self.calls))
        return self.states[done]

    def snapshot(self, ct, name):
        if not self.can_snapshot:
            raise RuntimeError('snapshot feature is not available')
        self.calls.append('snapshot')

    def needs_restart(self, ct):
        return self.old_libs

    def restart(self, ct):
        self.calls.append('reiniciar')

    def upgrade(self, ct, packages):
        self.calls.append(('install', tuple(packages)))
        if not self.install_ok:
            raise RuntimeError('dpkg falló')

    def rollback(self, ct, name):
        self.calls.append('rollback')

    def drop_old(self, ct, keep):
        self.calls.append('limpiar')

    def save_patch(self, ct, result):
        self.saved = result

    def patch_status(self, ct):
        return None


class Patching(unittest.TestCase):
    def setUp(self):
        private(self)

    def run_patch(self, node, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            central.patch(node, 100, **kwargs)
        return node

    def test_security_and_debian_stable_are_chosen_but_not_third_parties(self):
        self.assertEqual(central.security_updates(SIMULATION), ['openssl', 'vim', 'libc6', 'tzdata'])

    def test_each_update_comes_with_its_versions(self):
        self.assertEqual(central.security_details(SIMULATION)[:2],
                         [('openssl', '1', '2'), ('vim', '1', '2')])
        self.assertEqual(central.security_details('Inst nuevo (3 Debian-Security:13 [amd64])'),
                         [('nuevo', '', '3')])

    def test_the_result_says_when_and_what(self):
        node = self.run_patch(PatchNode())
        self.assertRegex(node.saved['fecha'], r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$')
        self.assertEqual(node.saved['detalle'][0], 'openssl 1 → 2')
        self.assertEqual(len(node.saved['detalle']), 4)

    def test_it_snapshots_before_installing(self):
        node = self.run_patch(PatchNode())
        self.assertEqual(node.calls, ['snapshot', ('install', ('openssl', 'vim', 'libc6', 'tzdata')), 'limpiar'])
        self.assertEqual(node.saved['estado'], 'Actualizado')

    def test_without_snapshot_nothing_is_installed(self):
        node = self.run_patch(PatchNode(snapshot=False))
        self.assertEqual(node.calls, [])
        self.assertIn('Sin snapshot', node.saved['estado'])

    def test_a_broken_service_rolls_back(self):
        node = self.run_patch(PatchNode(after=({'x.service', 'nginx.service'}, {'web'}, {'80'})))
        self.assertIn('rollback', node.calls)
        self.assertIn('nginx.service', node.saved['estado'])

    def test_a_missing_container_or_port_rolls_back(self):
        for after in (({'x.service'}, set(), {'80'}), ({'x.service'}, {'web'}, set())):
            self.assertIn('rollback', self.run_patch(PatchNode(after=after)).calls)

    def test_it_restarts_when_processes_keep_old_libraries(self):
        node = self.run_patch(PatchNode(old_libs=True))
        self.assertEqual(node.calls, ['snapshot', ('install', ('openssl', 'vim', 'libc6', 'tzdata')), 'reiniciar', 'limpiar'])
        self.assertEqual(node.saved['estado'], 'Actualizado y reiniciado')

    def test_it_does_not_restart_without_need(self):
        self.assertNotIn('reiniciar', self.run_patch(PatchNode()).calls)

    def test_something_lost_after_restarting_rolls_back(self):
        node = self.run_patch(PatchNode(old_libs=True, after=({'x.service'}, set(), {'80'})))
        self.assertIn('rollback', node.calls)

    def test_if_undoing_does_not_bring_it_back_the_snapshot_is_kept(self):
        down = ({'x.service'}, set(), {'80'})
        node = self.run_patch(PatchNode(old_libs=True, after=down, restored=down))
        self.assertIn('REVISAR A MANO', node.saved['estado'])
        self.assertNotIn('limpiar', node.calls)

    def test_enrolling_agents_and_upgrading_packages_are_different_methods(self):
        self.assertEqual(list(inspect.signature(central.Node.install).parameters), ['self', 'ct'])

    def test_a_failed_install_rolls_back(self):
        self.assertIn('rollback', self.run_patch(PatchNode(install=False)).calls)

    def test_a_patch_that_was_undone_in_one_machine_is_not_put_in_the_others_that_night(self):
        nodes, tried = {ct: PatchNode(install=ct != 100) for ct in (100, 109, 111)}, []

        class All:
            eligible = lambda self: [(109, 'b'), (100, 'a'), (111, 'c')]
            pct, host = PatchNode.pct, PatchNode.host

            def __getattr__(self, name):
                return lambda ct, *args: getattr(nodes[ct], name)(ct, *args)
        nodes[111].simulation = lambda ct: ''                   # no tiene ese paquete: no le afecta
        nodes[111].refresh = lambda ct: tried.append(ct)
        for one in nodes.values():
            one.patch_status = lambda ct, one=one: one.saved
        with mock.patch.object(central, 'weight', lambda ct: ct), mock.patch.object(central, 'analyze', lambda *a: None), mock.patch.object(central, 'backup_all'), mock.patch.object(central, 'running', return_value=[]), \
                mock.patch.object(central, 'backup', return_value=[]), mock.patch.object(central.recuperacion, 'recover'), mock.patch.object(central, 'ready', return_value=True), \
                mock.patch.object(central, 'settled', lambda *a, **k: []), contextlib.redirect_stdout(io.StringIO()) as said:
            central.night(All())
        self.assertIn('rollback', nodes[100].calls, said.getvalue())
        self.assertEqual((nodes[109].calls, tried), ([], [111]), said.getvalue())
        self.assertIn('ha salido mal en otro equipo', said.getvalue())

    def test_the_same_failed_update_is_not_retried_every_night(self):
        node = self.run_patch(PatchNode(install=False))
        again = PatchNode()
        again.patched = node.saved
        again.patch_status = lambda ct: node.saved
        self.assertEqual(self.run_patch(again).calls, [])

    def test_the_snapshot_is_removed_after_undoing(self):
        node = self.run_patch(PatchNode(install=False))
        self.assertEqual(node.calls[-2:], ['rollback', 'limpiar'])

    def test_old_snapshots_expire_every_night_even_without_updates(self):
        node = PatchNode()
        node.simulation = lambda ct: ''
        self.assertEqual(self.run_patch(node).expired, [100])

    def test_a_snapshot_still_needed_by_hand_is_kept(self):
        node = PatchNode()
        central.rules(node).block(100, 'REVISAR A MANO, no se pudo volver')
        with self.assertRaises(politicas.Refused):
            self.run_patch(node)
        self.assertEqual((node.expired, node.calls), ([], []))

    def test_only_our_snapshots_older_than_two_days_are_stale(self):
        listing = ('`-> antes_parches_202612150400 x\n `-> antes_parches_202612190400\n'
                   '  `-> mi_copia_202601010000\n   `-> current')
        now = central.datetime.datetime(2026, 12, 20, 4, 0)
        self.assertEqual(central.stale(listing, now), ['antes_parches_202612150400'])

    def test_a_full_disk_is_left_alone(self):
        node = self.run_patch(PatchNode(free=100))
        self.assertEqual(node.calls, [])

    def test_simulating_changes_nothing(self):
        node = self.run_patch(PatchNode(), simulate=True)
        self.assertEqual((node.calls, node.saved), ([], None))

    def test_trading_passwords_and_reservas_are_never_patched(self):
        self.assertTrue({102, 103, 108} <= central.NEVER_PATCH)
        policy = politicas.Policy(central.CFG, PatchNode(), excluded={109})
        allowed = [ct for ct in (100, 102, 103, 108, 109) if not policy.decide(ct, 'parches', 'noche')]
        self.assertEqual(allowed, [100])
        self.assertIsNone(policy.decide(102, 'parches', 'boton'))      # con tu botón, sí

    def test_the_result_reaches_the_panel(self):
        node = FakeNode(docker=False)
        node.patched = dict(fecha='2026-12-19', estado='Actualizado', paquetes=2)
        central.analyze(node, 100)
        rows = [r for r in json.loads(node.written[100, central.APPS]) if r['nombre'] == 'Parches']
        self.assertEqual([(r['dependencia'], r['version'], r['declarada']) for r in rows],
                         [('Actualizado', '2', '2026-12-19')])

    def test_patches_run_before_the_daily_analysis(self):
        units = central.units('/root/analisis-central.py')
        self.assertIn('OnCalendar=*-*-* 04:00', units['analisis-cve-parches.timer'])
        self.assertIn('analisis-central.py parchear\n', units['analisis-cve-parches.service'])


class Databases(unittest.TestCase):
    """Todo lo que sea una base de datos en un CT se encuentra y se copia."""

    def find(self, files):
        with tempfile.TemporaryDirectory() as root:
            for name, data in files.items():
                path = Path(root) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            out = subprocess.run([sys.executable, '-c', central.FINDER, root],
                                 capture_output=True, text=True, check=True).stdout
            return sorted((Path(p).relative_to(root).as_posix(), kind)
                          for p, kind in json.loads(out)['ficheros'])

    def test_sqlite_and_bolt_files_are_found_wherever_they_live(self):
        lite, bolt = b'SQLite format 3\x00resto', b'\x00' * 16 + b'\xed\xda\x0c\xed' + b'resto'
        self.assertEqual(self.find({
            'opt/vaultwarden/data/db.sqlite3': lite,
            'opt/AdGuardHome/data/stats.db': bolt,
            'var/lib/docker/volumes/liga/_data/liga.db': lite,
            'home/yo/liga/liga.db': lite,
        }), [('home/yo/liga/liga.db', 'sqlite'), ('opt/AdGuardHome/data/stats.db', 'bolt'),
             ('opt/vaultwarden/data/db.sqlite3', 'sqlite'),
             ('var/lib/docker/volumes/liga/_data/liga.db', 'sqlite')])

    def test_copies_caches_and_system_files_are_not_databases_to_copy(self):
        lite = b'SQLite format 3\x00'
        self.assertEqual(self.find({
            'var/lib/docker/volumes/o/_data/db_backups/old.sqlite': lite,
            'home/yo/app.copia-1/app.db': lite,
            'root/.cache/trivy/java.db': lite,
            'var/log/wtmp.db': lite,
            'var/lib/docker/overlay2/x/a.db': lite,
            'var/lib/docker/volumes/metadata.db': b'\x00' * 16 + b'\xed\xda\x0c\xed',
            'usr/share/x.db': lite,
            'etc/aliases.db': b'otra cosa',
            'opt/app/notas.db': b'texto',
        }), [])

    def node(self, answer, broken=()):
        class Fake:
            def __init__(self):
                self.copied = []

            def databases_listing(self, ct):
                return answer

            def export(self, ct, argv, path, keep=3):
                if any(word in ' '.join(argv) for word in broken):
                    raise RuntimeError('sin respuesta')
                self.copied.append((ct, argv, str(path), keep))
        return Fake()

    FOUND = dict(servidores=[['tienda-db-1', 'postgres']], nativos=['mariadb'],
                 ficheros=[['/var/lib/docker/volumes/datos_vol/_data/liga.db', 'sqlite']])

    def test_every_one_is_copied_each_with_its_own_series(self):
        node = self.node(self.FOUND)
        paths = central.backup(node, 109)
        (server, native, lite) = node.copied
        self.assertIn('pg_dumpall', server[1][-1])
        self.assertEqual(server[1][:3], ['docker', 'exec', 'tienda-db-1'])
        self.assertIn('mariadb-dump', native[1][-1])
        self.assertIn('.backup(', lite[1][2])
        self.assertRegex(server[2], r'/ct109\.tienda-db-1\.\d{14}\.sql\.gz$')
        self.assertRegex(lite[2], r'/ct109\.datos_vol_liga\.db\.\d{14}\.db\.gz$')
        self.assertEqual(lite[3], central.KEEP_COPIES)
        self.assertEqual(len(paths), 3)

    def test_a_copy_that_fails_does_not_stop_the_others_but_is_an_error(self):
        node = self.node(self.FOUND, broken=['pg_dumpall'])
        with self.assertRaises(RuntimeError) as error:
            central.backup(node, 109)
        self.assertIn('tienda-db-1', str(error.exception))
        self.assertEqual(len(node.copied), 2)

    def test_an_answer_that_is_not_the_list_is_an_error_not_an_empty_ct(self):
        node = central.Node()
        with mock.patch.object(node, 'run', return_value=''), self.assertRaises(ValueError):
            central.backup(node, 100)

    def test_the_names_are_said_for_the_card(self):
        self.assertEqual(central.describe(central.databases(self.node(self.FOUND), 109)),
                         'PostgreSQL en tienda-db-1, MariaDB del equipo, SQLite liga.db')

    def test_the_night_run_goes_through_every_ct_and_leaves_what_failed(self):
        node = self.node(self.FOUND, broken=['pg_dumpall'])
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(central, 'COPIES', folder), \
                contextlib.redirect_stdout(io.StringIO()):
            central.backup_all(node, [(108, 'club'), (109, 'liga')])
            left = json.loads((Path(folder) / 'fallos.json').read_text(encoding='utf-8'))
        self.assertEqual({row[0] for row in node.copied}, {108, 109})
        self.assertEqual(len(left['fallos']), 2)
        self.assertIn('club', left['fallos'][0])

    def test_the_monitoring_ct_is_copied_too_although_it_is_never_patched(self):
        listing = f'VMID Status Lock Name\n{central.MONITOR} running vigia\n108 running club\n104 stopped x\n'
        with mock.patch.object(central.subprocess, 'check_output', return_value=listing):
            self.assertEqual(central.running(), [(108, 'club')])
            self.assertEqual(central.running(monitor=True),
                             [(central.MONITOR, 'vigia'), (108, 'club')])

    def test_a_clone_of_a_trial_is_not_a_machine(self):
        """El 113 de una prueba salió en el inventario y en los avisos como si fuera un equipo más."""
        listing = 'VMID Status Lock Name\n108 running club\n113 running sandbox-108\n114 running sandbox-mio\n'
        configs = {'113': 'hostname: sandbox-108\ndescription: atalaya-sandbox abc%0A\n', '114': 'hostname: sandbox-mio\n'}
        with mock.patch.object(central.subprocess, 'check_output', lambda argv, **_: listing if argv[1] == 'list' else configs[argv[2]]):
            self.assertEqual(central.running(), [(108, 'club'), (114, 'sandbox-mio')])

    def test_asking_again_for_the_machines_runs_no_more_commands_until_something_changes(self):
        """Cada orden «pct» es cara: lo ya preguntado no se repite mientras nada cambie."""
        ran, clock, on = [], [1000.0], [('108', '109')]
        def listing(*_, **__):
            ran.append('lista')
            return 'VMID Status Lock Name\n' + ''.join(f'{ct} running m{ct}\n' for ct in on[0])
        def inside(ct, *_, **__):
            ran.append(ct)
            return 'si\n' if ct == 108 else ''
        node = central.Node()
        node.run = inside
        with mock.patch.object(central.subprocess, 'check_output', listing), \
                mock.patch.object(central, 'started', lambda: on[0]), \
                mock.patch.object(central.time, 'monotonic', lambda: clock[0]):
            self.assertEqual(node.eligible(), [(108, 'm108')])
            ran.clear()
            self.assertEqual(node.eligible(), [(108, 'm108')])
            self.assertEqual(ran, [109])        # el que no tiene agente se vuelve a mirar: puede estrenarlo ya
            on[0] = ('109',)                    # se apaga uno: se nota sin esperar
            ran.clear()
            self.assertEqual(node.eligible(), [])
            self.assertEqual(ran, ['lista', 109])
            on[0] = ('108', '109')
            clock[0] += central.Node.KEEP + 1
            ran.clear()
            node.eligible()
            self.assertEqual(ran, ['lista', 108, 109])

    def mirrored(self, mounted=True, runs=1):
        node = self.node(self.FOUND)

        def export(ct, argv, path, keep=3):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(b'datos')
        node.export = export
        problems = []
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as other, \
                mock.patch.object(central, 'COPIES', first), \
                mock.patch.object(central, 'MIRROR', other), \
                mock.patch.object(central.os.path, 'ismount', return_value=mounted):
            kept = central.backup(node, 109, problems)
            names = sorted(p.name for p in Path(other).iterdir())
        return kept, names, problems

    def test_every_copy_also_goes_to_the_second_disk(self):
        kept, names, problems = self.mirrored()
        self.assertEqual(names, sorted(Path(p).name for p in kept))
        self.assertEqual(problems, [])

    def test_an_unmounted_second_disk_is_said_and_nothing_is_written_in_its_place(self):
        kept, names, problems = self.mirrored(mounted=False)
        self.assertEqual((len(kept), names), (3, []))
        self.assertIn('segundo disco', problems[0])

    def test_without_a_second_disk_configured_nothing_changes(self):
        node, problems = self.node(self.FOUND), []
        with mock.patch.object(central, 'MIRROR', ''):
            self.assertEqual(len(central.backup(node, 109, problems)), 3)
        self.assertEqual(problems, [])

    def test_the_second_disk_keeps_only_the_last_ones_of_each_series(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as other, \
                mock.patch.object(central, 'MIRROR', other), \
                mock.patch.object(central.os.path, 'ismount', return_value=True):
            for day in range(10):
                path = Path(first) / f'ct1.x.db.202612{day + 10}040000.db.gz'
                path.write_bytes(b'x')
                central.mirror(path)
            self.assertEqual(len(list(Path(other).iterdir())), central.KEEP_COPIES)

    def test_without_a_copy_the_patches_do_not_touch_the_ct(self):
        private(self)
        node = PatchNode()
        with mock.patch.object(central, 'backup', side_effect=RuntimeError('sin copia')), \
                contextlib.redirect_stdout(io.StringIO()):
            central.patch(node, 100)
        self.assertIn('Sin copia de la base', node.saved['estado'])
        self.assertNotIn('upgrade', str(node.calls))


class Panels(unittest.TestCase):
    def test_the_hourly_round_checks_the_panels_and_a_failure_stops_nothing(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch('sys.stderr', io.StringIO()) as said:
            script = Path(folder) / 'grafana-elite.py'
            central.refresh_panels(script)                      # sin él no hace nada
            script.write_text(f"import sys, pathlib; pathlib.Path({str(Path(folder) / 'visto')!r}).write_text(sys.argv[1])")
            central.refresh_panels(script)
            self.assertEqual((Path(folder) / 'visto').read_text(), 'repasar')
            for place in ('analisis-central.py', 'inventory/analisis-central.py'):      # suelto en /root o con todo lo demás
                (Path(folder) / 'visto').unlink()
                with mock.patch.object(central, '__file__', str(Path(folder) / place)):
                    central.refresh_panels()
                self.assertTrue((Path(folder) / 'visto').exists(), place)
            script.write_text("raise SystemExit('no se puede')")
            central.refresh_panels(script)
        self.assertIn('no se puede', said.getvalue())


if __name__ == '__main__':
    unittest.main()
